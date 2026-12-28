--TEST--
Inspector CK28.2: Live asynchronous OTLP/HTTP push bridge in inspectord (--otlp-endpoint, batching, custom headers, /api/health telemetry)
--SKIPIF--
<?php
if (!extension_loaded('inspector')) echo 'skip inspector extension not loaded';
if (!is_executable(__DIR__ . '/../../build/daemon/inspectord')) echo 'skip inspectord not built';
?>
--FILE--
<?php
declare(strict_types=1);

$php = PHP_BINARY;
$ext = __DIR__ . '/../modules/inspector.so';
$daemonBin = __DIR__ . '/../../build/daemon/inspectord';

$tmp = sys_get_temp_dir() . '/inspector_ck282_' . getmypid();
@mkdir($tmp, 0777, true);

$collectorScript = $tmp . '/mock_collector.php';
$capturedFile = $tmp . '/received_otlp.json';
$capturedHdrFile = $tmp . '/received_hdr.txt';
$portFile = $tmp . '/collector.port';

file_put_contents($collectorScript, <<<'PHP'
<?php
$portFile = $argv[1];
$outBody = $argv[2];
$outHdr = $argv[3];

$srv = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
if (!$srv) {
    fwrite(STDERR, "bind failed: $errstr\n");
    exit(1);
}
$name = stream_socket_get_name($srv, false);
$parts = explode(':', $name);
file_put_contents($portFile, end($parts));

$conn = @stream_socket_accept($srv, 15);
if (!$conn) {
    exit(2);
}
stream_set_timeout($conn, 5);
$raw = '';
$hdrEnd = false;
$contentLen = 0;
while (!feof($conn)) {
    $chunk = fread($conn, 4096);
    if ($chunk === false || $chunk === '') break;
    $raw .= $chunk;
    if ($hdrEnd === false) {
        $pos = strpos($raw, "\r\n\r\n");
        if ($pos !== false) {
            $hdrEnd = $pos + 4;
            if (preg_match('/Content-Length:\s*(\d+)/i', substr($raw, 0, $pos), $m)) {
                $contentLen = (int)$m[1];
            }
        }
    }
    if ($hdrEnd !== false && strlen($raw) >= $hdrEnd + $contentLen) {
        break;
    }
}
if ($hdrEnd !== false) {
    file_put_contents($outHdr, substr($raw, 0, $hdrEnd));
    file_put_contents($outBody, substr($raw, $hdrEnd, $contentLen));
}
fwrite($conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
fclose($conn);
fclose($srv);
PHP);

$gwScript = $tmp . '/gw.php';
file_put_contents($gwScript, <<<'PHP'
<?php
function gwHandler(): int {
    usleep(1000);
    return 1;
}
gwHandler();
echo inspector_traceparent() . "\n";
PHP);

$billScript = $tmp . '/bill.php';
file_put_contents($billScript, <<<'PHP'
<?php
function billHandler(): int {
    usleep(1000);
    return 2;
}
billHandler();
PHP);

$runCmd = function (array $cmd, array $envExtra = []): array {
    $env = $_ENV;
    foreach ($_SERVER as $k => $v) {
        if (is_string($v) && !isset($env[$k])) {
            $env[$k] = $v;
        }
    }
    foreach ($envExtra as $k => $v) {
        $env[$k] = $v;
    }
    $proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $env);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $rc = proc_close($proc);
    return [$rc, (string)$out, (string)$err];
};

$collectorProc = null;
$collectorPipes = [];
$daemonProc = null;
$daemonPipes = [];
$sock = $tmp . '/inspectord.sock';
$db = $tmp . '/inspectord.db';

try {
    // 1. Start mock OTLP/HTTP collector
    $collectorProc = proc_open(
        [$php, '-n', $collectorScript, $portFile, $capturedFile, $capturedHdrFile],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $collectorPipes
    );
    $collectorPort = '';
    for ($i = 0; $i < 60; $i++) {
        if (is_file($portFile)) {
            $collectorPort = trim((string)file_get_contents($portFile));
            if ($collectorPort !== '') break;
        }
        usleep(50000);
    }
    if ($collectorPort === '') {
        throw new RuntimeException('Mock OTLP collector failed to bind');
    }

    // 2. Start inspectord with live OTLP bridge enabled
    $httpPort = 18900 + (getmypid() % 1000);
    $daemonProc = proc_open(
        [
            $daemonBin,
            '--socket', $sock,
            '--db', $db,
            '--http', "127.0.0.1:$httpPort",
            '--otlp-endpoint', "http://127.0.0.1:$collectorPort/v1/traces",
            '--otlp-header', 'X-Api-Key=secret-live-token',
            '--otlp-batch-size', '2',
            '--otlp-flush-interval', '200ms',
            '--otlp-min-span', '0',
            '--quiet',
        ],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $daemonPipes
    );

    $ready = false;
    for ($i = 0; $i < 60; $i++) {
        $h = @file_get_contents("http://127.0.0.1:$httpPort/api/health");
        if ($h !== false && str_contains($h, '"status":"ok"')) {
            $ready = true;
            break;
        }
        usleep(50000);
    }
    if (!$ready) {
        throw new RuntimeException('inspectord did not become ready');
    }

    // 3. Send 2 linked PHP traces (gateway -> billing)
    [$rc1, $tpRaw] = $runCmd([$php, '-n', '-d', "extension=$ext",
        '-d', 'inspector.enabled=1', '-d', 'inspector.mode=always_on',
        '-d', 'inspector.service_name=gateway', '-d', "inspector.socket=$sock", $gwScript]);
    $tp = trim($tpRaw);
    [$rc2] = $runCmd([$php, '-n', '-d', "extension=$ext",
        '-d', 'inspector.enabled=1', '-d', 'inspector.mode=always_on',
        '-d', 'inspector.service_name=billing', '-d', "inspector.socket=$sock", $billScript],
        ['HTTP_TRACEPARENT' => $tp]);
    echo 'php_runs=' . (($rc1 === 0 && $rc2 === 0 && strlen($tp) === 55) ? 'ok' : 'fail') . "\n";

    // 4. Wait for OTLP batch delivery and verify health telemetry
    $health = null;
    for ($i = 0; $i < 80; $i++) {
        $hRaw = @file_get_contents("http://127.0.0.1:$httpPort/api/health");
        $h = $hRaw !== false ? json_decode($hRaw, true) : null;
        if (is_array($h) && ($h['otlp']['exported_traces'] ?? 0) >= 2 && is_file($capturedFile)) {
            $health = $h;
            break;
        }
        usleep(50000);
    }
    if (!is_array($health)) {
        throw new RuntimeException('OTLP batch was not exported in time');
    }

    $healthRaw = json_encode($health);
    echo 'health_otlp_ok=' . (
        ($health['otlp']['enabled'] ?? false) === true &&
        ($health['otlp']['exported_traces'] ?? 0) === 2 &&
        ($health['otlp']['exported_batches'] ?? 0) === 1 &&
        ($health['otlp']['failed_batches'] ?? -1) === 0 &&
        !str_contains((string)$healthRaw, 'secret-live-token') ? 'yes' : 'no'
    ) . "\n";

    $hdr = (string)file_get_contents($capturedHdrFile);
    $body = (string)file_get_contents($capturedFile);
    $doc = json_decode($body, true, 512, JSON_THROW_ON_ERROR);
    $tidHex = substr($tp, 3, 32);

    $svcs = [];
    $seenSpans = [];
    $allOk = true;
    foreach ($doc['resourceSpans'] ?? [] as $rs) {
        foreach ($rs['resource']['attributes'] ?? [] as $kv) {
            if ($kv['key'] === 'service.name') {
                $svcs[] = $kv['value']['stringValue'] ?? '';
            }
        }
        foreach ($rs['scopeSpans'][0]['spans'] ?? [] as $sp) {
            if (($sp['traceId'] ?? '') !== $tidHex || !(($sp['flags'] ?? 0) & 1) || isset($seenSpans[$sp['spanId']])) {
                $allOk = false;
            }
            $seenSpans[$sp['spanId']] = true;
        }
    }
    sort($svcs);
    echo 'collector_hdr_ok=' . (str_contains($hdr, 'POST /v1/traces HTTP/1.1') && str_contains($hdr, 'X-Api-Key: secret-live-token') ? 'yes' : 'no') . "\n";
    echo 'collector_svcs=' . implode(',', $svcs) . ' spans_valid=' . ($allOk && count($seenSpans) >= 4 ? 'yes' : 'no') . "\n";
} finally {
    if (is_resource($daemonProc)) {
        @proc_terminate($daemonProc);
        foreach ($daemonPipes as $p) {
            if (is_resource($p)) @fclose($p);
        }
        @proc_close($daemonProc);
    }
    if (is_resource($collectorProc)) {
        @proc_terminate($collectorProc);
        foreach ($collectorPipes as $p) {
            if (is_resource($p)) @fclose($p);
        }
        @proc_close($collectorProc);
    }
    $clean = function (string $dir) use (&$clean): void {
        if (!is_dir($dir)) return;
        foreach (scandir($dir) ?: [] as $f) {
            if ($f === '.' || $f === '..') continue;
            $p = "$dir/$f";
            is_dir($p) ? $clean($p) : @unlink($p);
        }
        @rmdir($dir);
    };
    $clean($tmp);
}
?>
--EXPECT--
php_runs=ok
health_otlp_ok=yes
collector_hdr_ok=yes
collector_svcs=billing,gateway spans_valid=yes
