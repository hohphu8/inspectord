--TEST--
Inspector CK28.1: OpenTelemetry OTLP/HTTP JSON export via CLI (--otel) and Daemon API (/api/traces/{id}/otlp, /api/distributed/{trace_id}/otlp)
--SKIPIF--
<?php
if (!extension_loaded('inspector')) echo 'skip inspector extension not loaded';
if (!is_file(PHP_EXTENSION_DIR . '/pdo.so') || !is_file(PHP_EXTENSION_DIR . '/pdo_sqlite.so')) {
    die('skip pdo and pdo_sqlite modules required for the child PHP process');
}
if (!is_executable(__DIR__ . '/../../build/cli/inspector-dump')) echo 'skip inspector-dump not built';
if (!is_executable(__DIR__ . '/../../build/daemon/inspectord')) echo 'skip inspectord not built';
?>
--FILE--
<?php
declare(strict_types=1);

$php = PHP_BINARY;
$ext = __DIR__ . '/../modules/inspector.so';
$cli = __DIR__ . '/../../build/cli/inspector-dump';
$daemonBin = __DIR__ . '/../../build/daemon/inspectord';

$tmp = sys_get_temp_dir() . '/inspector_ck281_' . getmypid();
$dirGw = $tmp . '/gw';
@mkdir($dirGw, 0777, true);

$gwScript = $tmp . '/gateway.php';
file_put_contents($gwScript, <<<'PHP'
<?php
function gatewayWork(): void {
    if (class_exists('PDO') && in_array('sqlite', PDO::getAvailableDrivers(), true)) {
        $pdo = new PDO('sqlite::memory:');
        $pdo->exec('CREATE TABLE items (id INT, secret TEXT)');
        $pdo->exec("INSERT INTO items VALUES (1, 'sensitive-literal-value')");
        $pdo->query('SELECT "demo_string"')->fetchAll();
        $pdo->query("SELECT * FROM items WHERE secret = 'sensitive-literal-value'")->fetchAll();
    }
    try {
        throw new RuntimeException('caught-otel-event email=alice@canary.test password=canary_secret_99');
    } catch (Throwable $e) {
    }
    @trigger_error('warn token=canary_warn_88', E_USER_WARNING);
    usleep(3000);
}
gatewayWork();
echo inspector_traceparent() . "\n";
PHP);

$billScript = $tmp . '/billing.php';
file_put_contents($billScript, <<<'PHP'
<?php
function billingCharge(): int {
    $buf = str_repeat('b', 128 * 1024);
    usleep(2000);
    return strlen($buf);
}
billingCharge();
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

$daemonProc = null;
$daemonPipes = [];
$sock = $tmp . '/inspectord.sock';
$db = $tmp . '/inspectord.db';

try {
    // 1. Capture offline .itrace file for CLI --otel verification
    [$rcGwFile, $gwTpRaw] = $runCmd([$php, '-n', '-d', 'extension=pdo', '-d', 'extension=pdo_sqlite', '-d', "extension=$ext",
        '-d', 'inspector.enabled=1', '-d', 'inspector.mode=always_on',
        '-d', 'inspector.alloc_tracking=1', '-d', 'inspector.service_name=gateway',
        '-d', 'inspector.socket=', '-d', "inspector.trace_dir=$dirGw", $gwScript]);
    $gwTraceFile = glob($dirGw . '/*.itrace')[0] ?? '';
    $gwTp = trim($gwTpRaw);
    echo 'gw_captured=' . (($rcGwFile === 0 && $gwTraceFile !== '' && strlen($gwTp) === 55) ? 'yes' : 'no') . "\n";

    // 2. CLI --otel - (stdout pure JSON)
    [$rcOtelStd, $otelStd] = $runCmd([$cli, $gwTraceFile, '--otel', '-', '--otel-min-span', '0']);
    $doc = json_decode($otelStd, true, 512, JSON_THROW_ON_ERROR);
    $rspan = $doc['resourceSpans'][0] ?? null;
    $spans = $rspan['scopeSpans'][0]['spans'] ?? [];
    $resAttrs = [];
    foreach ($rspan['resource']['attributes'] ?? [] as $kv) {
        $resAttrs[$kv['key']] = $kv['value'];
    }
    $version = phpversion('inspector');
    $sdk = $resAttrs['telemetry.sdk.version']['stringValue'] ?? null;
    $scope = $rspan['scopeSpans'][0]['scope']['version'] ?? null;
    echo 'otel_version_match=' . ($sdk === $version && $scope === $version ? 'yes' : 'no') . "\n";
    $hasGwSpan = false;
    $hasExceptionEv = false;
    $hasAllocAttr = false;
    foreach ($spans as $sp) {
        if (($sp['name'] ?? '') === 'gatewayWork') {
            $hasGwSpan = true;
            foreach ($sp['attributes'] ?? [] as $kv) {
                if ($kv['key'] === 'inspector.alloc_bytes') {
                    $hasAllocAttr = true;
                }
            }
        }
        foreach ($sp['events'] ?? [] as $ev) {
            if (($ev['name'] ?? '') === 'exception') {
                $hasExceptionEv = true;
            }
        }
    }
    echo "cli_stdout_rc=$rcOtelStd service=" . ($resAttrs['service.name']['stringValue'] ?? '') . "\n";
    echo 'cli_spans_ok=' . (($hasGwSpan && $hasExceptionEv && $hasAllocAttr) ? 'yes' : 'no') . "\n";
    $sqlSpans = array_filter($spans, fn($s) => str_starts_with($s['name'], 'SQL '));
    [$rawRc, $rawSQL] = $runCmd([$cli, $gwTraceFile, '--otel', '-', '--otel-raw-sql']);
    echo 'cli_sql_redacted=' . (count($sqlSpans) === 4 && $rawRc === 0 &&
        str_contains($rawSQL, 'sensitive-literal-value') && str_contains($rawSQL, 'demo_string') &&
        !str_contains($otelStd, 'demo_string') && !str_contains($otelStd, 'sensitive-literal-value') ? 'yes' : 'no') . "\n";

    // Privacy canary: exception.message, stacktrace, and PHP warning secrets omitted by default
    [$rawErrRc, $rawErrJson] = $runCmd([$cli, $gwTraceFile, '--otel', '-', '--otel-min-span', '0', '--otel-raw-errors']);
    echo 'cli_err_redacted=' . ($rawErrRc === 0 &&
        !str_contains($otelStd, 'exception.message') &&
        !str_contains($otelStd, 'exception.stacktrace') &&
        !str_contains($otelStd, 'alice@canary.test') &&
        !str_contains($otelStd, 'canary_secret_99') &&
        !str_contains($otelStd, 'canary_warn_88') &&
        str_contains($rawErrJson, 'alice@canary.test') &&
        str_contains($rawErrJson, 'canary_secret_99') &&
        str_contains($rawErrJson, 'canary_warn_88') ? 'yes' : 'no') . "\n";

    // 3. CLI --otel <file> --otel-no-php-spans --otel-service custom-gw
    $outFile = $tmp . '/out-otlp.json';
    [$rcOtelFile, $outMsg] = $runCmd([$cli, $gwTraceFile, '--otel', $outFile, '--otel-no-php-spans', '--otel-service', 'custom-gw']);
    $docFile = json_decode((string)file_get_contents($outFile), true, 512, JSON_THROW_ON_ERROR);
    $fileSpans = $docFile['resourceSpans'][0]['scopeSpans'][0]['spans'] ?? [];
    $fileSvc = '';
    foreach ($docFile['resourceSpans'][0]['resource']['attributes'] ?? [] as $kv) {
        if ($kv['key'] === 'service.name') $fileSvc = $kv['value']['stringValue'] ?? '';
    }
    $noPhp = true;
    foreach ($fileSpans as $sp) {
        if (($sp['name'] ?? '') === 'gatewayWork') $noPhp = false;
    }
    echo "cli_file_rc=$rcOtelFile msg_ok=" . (str_contains($outMsg, 'Wrote OTLP JSON') ? 'yes' : 'no') . " svc=$fileSvc no_php=" . ($noPhp ? 'yes' : 'no') . "\n";

    // 4. Live inspectord daemon: ingest 2 linked services (gateway -> billing) and verify API OTLP export
    $port = 18800 + (getmypid() % 1000);
    $daemonProc = proc_open(
        [$daemonBin, '--socket', $sock, '--db', $db, '--http', "127.0.0.1:$port", '--quiet'],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $daemonPipes
    );
    if (!is_resource($daemonProc)) {
        throw new RuntimeException('Failed to spawn inspectord');
    }

    $ready = false;
    for ($i = 0; $i < 50; $i++) {
        $ctx = stream_context_create(['http' => ['timeout' => 1, 'ignore_errors' => true]]);
        $h = @file_get_contents("http://127.0.0.1:$port/api/health", false, $ctx);
        if ($h !== false && str_contains($h, '"status":"ok"')) {
            $ready = true;
            break;
        }
        usleep(50000);
    }
    if (!$ready) {
        throw new RuntimeException('Daemon health check timed out');
    }

    // Run gateway -> get its traceparent -> pass as HTTP_TRACEPARENT to billing
    [$rcLive1, $liveTpRaw] = $runCmd([$php, '-n', '-d', 'extension=pdo', '-d', 'extension=pdo_sqlite', '-d', "extension=$ext",
        '-d', 'inspector.enabled=1', '-d', 'inspector.mode=always_on',
        '-d', 'inspector.alloc_tracking=1', '-d', 'inspector.service_name=gateway',
        '-d', "inspector.socket=$sock", $gwScript]);
    $liveTp = trim($liveTpRaw);
    [$rcLive2] = $runCmd([$php, '-n', '-d', 'extension=pdo', '-d', 'extension=pdo_sqlite', '-d', "extension=$ext",
        '-d', 'inspector.enabled=1', '-d', 'inspector.mode=always_on',
        '-d', 'inspector.alloc_tracking=1', '-d', 'inspector.service_name=billing',
        '-d', "inspector.socket=$sock", $billScript], ['HTTP_TRACEPARENT' => $liveTp]);
    echo 'live_runs_ok=' . (($rcLive1 === 0 && $rcLive2 === 0 && strlen($liveTp) === 55) ? 'yes' : 'no') . "\n";

    // Wait for both traces to appear
    $list = [];
    for ($i = 0; $i < 40; $i++) {
        $rawList = @file_get_contents("http://127.0.0.1:$port/api/traces?limit=10");
        $decoded = $rawList !== false ? json_decode($rawList, true) : null;
        if (is_array($decoded) && isset($decoded['traces']) && count($decoded['traces']) >= 2) {
            $list = $decoded['traces'];
            break;
        }
        usleep(50000);
    }
    echo 'ingested=' . count($list) . "\n";

    $gwId = $list[count($list) - 1]['id'] ?? 0;
    $traceIdHex = substr($liveTp, 3, 32);

    // Single trace /api/traces/{id}/otlp (default omits error secrets; raw_errors=1 opts in)
    $singleJson = (string)file_get_contents("http://127.0.0.1:$port/api/traces/$gwId/otlp?min_span_us=0");
    $singleDoc = json_decode($singleJson, true, 512, JSON_THROW_ON_ERROR);
    $singleRawErr = (string)file_get_contents("http://127.0.0.1:$port/api/traces/$gwId/otlp?min_span_us=0&raw_errors=1");
    echo 'api_single_ok=' . (count($singleDoc['resourceSpans'] ?? []) === 1 ? 'yes' : 'no') . "\n";
    echo 'api_err_redacted=' . (
        !str_contains($singleJson, 'alice@canary.test') &&
        !str_contains($singleJson, 'canary_secret_99') &&
        !str_contains($singleJson, 'canary_warn_88') &&
        str_contains($singleRawErr, 'alice@canary.test') &&
        str_contains($singleRawErr, 'canary_secret_99') &&
        str_contains($singleRawErr, 'canary_warn_88') ? 'yes' : 'no') . "\n";

    // Distributed multi-service /api/distributed/{trace_id}/otlp
    $distJson = (string)file_get_contents("http://127.0.0.1:$port/api/distributed/$traceIdHex/otlp?min_span_us=0");
    $distDoc = json_decode($distJson, true, 512, JSON_THROW_ON_ERROR);
    $svcs = [];
    $seenSpans = [];
    $allTraceIdsMatch = true;
    foreach ($distDoc['resourceSpans'] ?? [] as $rs) {
        foreach ($rs['resource']['attributes'] ?? [] as $kv) {
            if ($kv['key'] === 'service.name') {
                $svcs[] = $kv['value']['stringValue'] ?? '';
            }
        }
        foreach ($rs['scopeSpans'][0]['spans'] ?? [] as $sp) {
            if (isset($seenSpans[$sp['spanId']]) || !(($sp['flags'] ?? 0) & 1)) {
                throw new RuntimeException('Duplicate span ID or missing sampled flag');
            }
            $seenSpans[$sp['spanId']] = true;
            if (($sp['traceId'] ?? '') !== $traceIdHex) {
                $allTraceIdsMatch = false;
            }
        }
    }
    sort($svcs);
    echo 'api_dist_svcs=' . implode(',', $svcs) . ' trace_match=' . ($allTraceIdsMatch ? 'yes' : 'no') . "\n";
} finally {
    if (is_resource($daemonProc)) {
        proc_terminate($daemonProc);
        foreach ($daemonPipes as $p) {
            if (is_resource($p)) @fclose($p);
        }
        proc_close($daemonProc);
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
gw_captured=yes
otel_version_match=yes
cli_stdout_rc=0 service=gateway
cli_spans_ok=yes
cli_sql_redacted=yes
cli_err_redacted=yes
cli_file_rc=0 msg_ok=yes svc=custom-gw no_php=yes
live_runs_ok=yes
ingested=2
api_single_ok=yes
api_err_redacted=yes
api_dist_svcs=billing,gateway trace_match=yes
