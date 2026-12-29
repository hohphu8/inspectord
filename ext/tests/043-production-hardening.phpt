--TEST--
Inspector CK29.3: Production hardening (HTTP auth token + HttpOnly cookie + CSRF, --socket-mode, --version, inspector-doctor --auth-token, OOM & shutdown resilience)
--EXTENSIONS--
inspector
--FILE--
<?php
declare(strict_types=1);

$php = PHP_BINARY;
$ext = realpath(__DIR__ . '/../modules/inspector.so');
$daemonBin = realpath(__DIR__ . '/../../build/daemon/inspectord');
$cliBin = realpath(__DIR__ . '/../../build/cli/inspector-dump');
$doctorBin = realpath(__DIR__ . '/../../bin/inspector-doctor');

$tmpDir = sys_get_temp_dir() . '/inspector_ck293_' . getmypid() . '_' . bin2hex(random_bytes(4));
mkdir($tmpDir, 0700, true);

function pickFreePort(): int {
    $s = stream_socket_server('tcp://127.0.0.1:0');
    $name = stream_socket_get_name($s, false);
    fclose($s);
    $parts = explode(':', $name);
    return (int) end($parts);
}

function httpRaw(int $port, string $raw): string {
    $fp = @fsockopen('127.0.0.1', $port, $errno, $errstr, 2.0);
    if (!$fp) {
        return '';
    }
    stream_set_timeout($fp, 2);
    fwrite($fp, $raw);
    $out = '';
    while (!feof($fp)) {
        $chunk = fread($fp, 8192);
        if ($chunk === false || $chunk === '') {
            break;
        }
        $out .= $chunk;
    }
    fclose($fp);
    return $out;
}

$daemonProc = null;
$daemonPipes = [];
try {
    // 1. CLI --version flags
    $v1 = [];
    exec(escapeshellarg($daemonBin) . ' --version 2>&1', $v1, $v1rc);
    $v2 = [];
    exec(escapeshellarg($cliBin) . ' --version 2>&1', $v2, $v2rc);
    echo "ver_daemon=" . ($v1rc === 0 && str_starts_with(implode('', $v1), 'inspectord ') ? '1' : '0') . "\n";
    echo "ver_cli=" . ($v2rc === 0 && str_starts_with(implode('', $v2), 'inspector-dump ') ? '1' : '0') . "\n";

    // 2. Live inspectord with INSPECTORD_AUTH_TOKEN & --socket-mode 0600
    $port = pickFreePort();
    $sock = $tmpDir . '/prod.sock';
    $db = $tmpDir . '/prod.db';
    $token = '0'; // Valid token that PHP treats as falsy.

    $env = $_ENV;
    $env['PATH'] = getenv('PATH') ?: '/usr/local/bin:/usr/bin:/bin';
    $env['INSPECTORD_AUTH_TOKEN'] = $token;
    $cmd = [
        $daemonBin,
        '--socket', $sock,
        '--socket-mode', '0600',
        '--db', $db,
        '--http', '127.0.0.1:' . $port,
        '--ui-dir', realpath(__DIR__ . '/../../ui'),
        '--quiet',
    ];
    $daemonProc = proc_open(
        $cmd,
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $daemonPipes,
        null,
        $env
    );
    $ready = false;
    for ($i = 0; $i < 60; ++$i) {
        if (file_exists($sock)) {
            $h = httpRaw($port, "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{$port}\r\n\r\n");
            if (str_contains($h, '200 OK')) {
                $ready = true;
                break;
            }
        }
        usleep(50000);
    }
    echo "daemon_ready=" . ($ready ? '1' : '0') . "\n";

    // Verify Unix socket mode 0600
    $sockMode = substr(sprintf('%o', fileperms($sock)), -4);
    echo "sock_mode={$sockMode}\n";

    // Ingest one PHP trace into the protected daemon
    $childCmd = implode(' ', [
        escapeshellarg($php), '-n',
        '-d', escapeshellarg('extension=' . $ext),
        '-d', 'inspector.enabled=1',
        '-d', escapeshellarg('inspector.socket=' . $sock),
        '-r', escapeshellarg('function f(){ return 42; } f();'),
    ]);
    exec($childCmd . ' 2>&1', $co, $crc);
    echo "ingest_rc={$crc}\n";

    $host = "127.0.0.1:{$port}";

    // Unauthenticated /api/health is minimal (no traces), /api/traces is 401
    $hAnon = httpRaw($port, "GET /api/health HTTP/1.1\r\nHost: {$host}\r\n\r\n");
    $tAnon = httpRaw($port, "GET /api/traces HTTP/1.1\r\nHost: {$host}\r\n\r\n");
    echo "anon_health_min=" . (str_contains($hAnon, '"auth_required":true') && !str_contains($hAnon, '"traces"') ? '1' : '0') . "\n";
    echo "anon_traces_401=" . (str_contains($tAnon, '401 Unauthorized') ? '1' : '0') . "\n";

    // Login sets HttpOnly SameSite=Strict cookie; cookie accesses /api/traces & full /api/health
    $body = json_encode(['token' => $token]);
    $login = httpRaw(
        $port,
        "POST /api/auth/login HTTP/1.1\r\nHost: {$host}\r\nOrigin: http://{$host}\r\nContent-Type: application/json\r\nContent-Length: " . strlen($body) . "\r\n\r\n{$body}"
    );
    $cookieOk = str_contains($login, '200 OK') &&
                str_contains($login, "Set-Cookie: inspectord_token={$token}; HttpOnly; SameSite=Strict; Path=/");
    echo "login_cookie=" . ($cookieOk ? '1' : '0') . "\n";

    // Ingestion runs on a separate worker. Wait for the actual trace.
    for ($i = 0; $i < 60; ++$i) {
        $tCookie = httpRaw($port, "GET /api/traces HTTP/1.1\r\nHost: {$host}\r\nCookie: inspectord_token={$token}\r\n\r\n");
        if (str_contains($tCookie, '"traces":[{')) break;
        usleep(50000);
    }
    echo "cookie_traces_200=" . (str_contains($tCookie, '200 OK') && str_contains($tCookie, '"traces":[{') ? '1' : '0') . "\n";

    // Cross-origin CSRF blocked even with valid Bearer token
    $csrf = httpRaw($port, "DELETE /api/traces HTTP/1.1\r\nHost: {$host}\r\nOrigin: https://evil.test\r\nAuthorization: Bearer {$token}\r\n\r\n");
    echo "csrf_403=" . (str_contains($csrf, '403 Forbidden') ? '1' : '0') . "\n";

    // 3. inspector-doctor with --auth-token against live protected daemon
    $docOut = [];
    $docCmd = implode(' ', [
        escapeshellarg($doctorBin),
        '--php', escapeshellarg($php),
        '--ext', escapeshellarg($ext),
        '--daemon-bin', escapeshellarg($daemonBin),
        '--dump-bin', escapeshellarg($cliBin),
        '--socket', escapeshellarg($sock),
        '--http', escapeshellarg("http://{$host}"),
        '--auth-token', escapeshellarg($token),
        '--json',
    ]);
    exec($docCmd . ' 2>&1', $docOut, $docRc);
    $docJson = json_decode(implode("\n", $docOut), true);
    $docHttpPass = false;
    $docSecPass = false;
    if (is_array($docJson['checks'] ?? null)) {
        foreach ($docJson['checks'] as $chk) {
            if (($chk['name'] ?? '') === 'daemon_http' && ($chk['status'] ?? '') === 'pass') {
                $docHttpPass = true;
            }
            if (($chk['name'] ?? '') === 'daemon_security' && ($chk['status'] ?? '') === 'pass') {
                $docSecPass = true;
            }
        }
    }
    echo "doctor_auth=" . ($docRc === 0 && !empty($docJson['ok']) && $docHttpPass && $docSecPass ? '1' : '0') . "\n";

    // 4. OOM crash resilience in worker mode (memory_limit=16M)
    $oomDir = $tmpDir . '/oom';
    mkdir($oomDir, 0700);
    $oomCmd = implode(' ', [
        escapeshellarg($php), '-n',
        '-d', 'memory_limit=16M',
        '-d', escapeshellarg('extension=' . $ext),
        '-d', 'inspector.enabled=1',
        '-d', 'inspector.worker_mode=1',
        '-d', escapeshellarg('inspector.trace_dir=' . $oomDir),
        '-d', 'inspector.socket=',
        '-r', escapeshellarg('inspector_begin("queue", "App\\Jobs\\OomJob"); $a = str_repeat("X", 20 * 1024 * 1024);'),
    ]);
    exec($oomCmd . ' 2>&1', $oomOut, $oomRc);
    $oomFiles = glob($oomDir . '/*.itrace');
    $oomSummaryOk = false;
    if (count($oomFiles) === 1) {
        $so = [];
        exec(escapeshellarg($cliBin) . ' ' . escapeshellarg($oomFiles[0]) . ' --summary 2>&1', $so, $src);
        $stxt = implode("\n", $so);
        $oomSummaryOk = ($src === 0 && str_contains($stxt, 'Request:  queue App\Jobs\OomJob'));
    }
    echo "oom_captured=" . ($oomRc !== 0 && count($oomFiles) === 1 && $oomSummaryOk ? '1' : '0') . "\n";

    // 5. register_shutdown_function resilience in normal mode
    $shDir = $tmpDir . '/shutdown';
    mkdir($shDir, 0700);
    $shCmd = implode(' ', [
        escapeshellarg($php), '-n',
        '-d', escapeshellarg('extension=' . $ext),
        '-d', 'inspector.enabled=1',
        '-d', escapeshellarg('inspector.trace_dir=' . $shDir),
        '-d', 'inspector.socket=',
        '-r', escapeshellarg('function onEnd(){ return strlen("ok"); } register_shutdown_function("onEnd");'),
    ]);
    exec($shCmd . ' 2>&1', $shOut, $shRc);
    $shFiles = glob($shDir . '/*.itrace');
    $shBal = false;
    if (count($shFiles) === 1) {
        $so = [];
        exec(escapeshellarg($cliBin) . ' ' . escapeshellarg($shFiles[0]) . ' --summary 2>&1', $so, $src);
        $shBal = ($src === 0 && str_contains(implode("\n", $so), 'Status:   complete (balanced=yes, unclosed=0, mismatched=0'));
    }
    echo "shutdown_fn_ok=" . ($shRc === 0 && count($shFiles) === 1 && $shBal ? '1' : '0') . "\n";
} finally {
    if (is_resource($daemonProc)) {
        proc_terminate($daemonProc, 15);
        foreach ($daemonPipes as $p) {
            if (is_resource($p)) {
                fclose($p);
            }
        }
        proc_close($daemonProc);
    }
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($tmpDir, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $item) {
        $item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
    }
    @rmdir($tmpDir);
}
?>
--INI--
inspector.enabled=0
--EXPECT--
ver_daemon=1
ver_cli=1
daemon_ready=1
sock_mode=0600
ingest_rc=0
anon_health_min=1
anon_traces_401=1
login_cookie=1
cookie_traces_200=1
csrf_403=1
doctor_auth=1
oom_captured=1
shutdown_fn_ok=1
