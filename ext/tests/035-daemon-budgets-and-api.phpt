--TEST--
Inspector CK26.3: inspectord --budgets live route budget evaluation (/api/health, /api/budgets, /api/trends)
--EXTENSIONS--
inspector
--SKIPIF--
<?php
$extDir = PHP_EXTENSION_DIR;
if (!file_exists($extDir . '/pdo.so') || !file_exists($extDir . '/pdo_sqlite.so')) {
    die('skip pdo_sqlite extension not available in ' . $extDir);
}
$daemon = realpath(__DIR__ . '/../../build/daemon/inspectord');
if (!$daemon || !is_executable($daemon)) {
    die('skip inspectord binary not built');
}
if (!function_exists('proc_open')) {
    die('skip proc_open unavailable');
}
?>
--FILE--
<?php
declare(strict_types=1);

$daemonBin = realpath(__DIR__ . '/../../build/daemon/inspectord');
$extPath = realpath(__DIR__ . '/../modules/inspector.so');
$extDir = PHP_EXTENSION_DIR;

$workDir = sys_get_temp_dir() . '/inspector_ck263_phpt_' . getmypid();
@mkdir($workDir, 0777, true);
$sock = $workDir . '/inspector.sock';
$db = $workDir . '/inspector.db';

$budgetFile = $workDir . '/budgets.yml';
file_put_contents($budgetFile, <<<'YAML'
version: 1

defaults:
  warmup: 0
  min_samples: 1
  max_uncaught_errors: 0

routes:
  "GET /api/ok":
    p95_duration: 20s
    max_n_plus_one: 0
    max_sql_errors: 0

  "GET /api/n1":
    p95_duration: 20s
    max_n_plus_one: 0

  "GET /api/unseen":
    p95_duration: 100ms
YAML
);

$badBudgetFile = $workDir . '/bad.yml';
file_put_contents($badBudgetFile, "version: 1\ndefaults:\n  unknown_key: 1\n");

$router = $workDir . '/router.php';
file_put_contents($router, <<<'PHP'
<?php
$path = strtok($_SERVER['REQUEST_URI'] ?? '/', '?');
$pdo = new PDO('sqlite::memory:');
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$pdo->exec('CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)');
$pdo->exec("INSERT INTO items (name) VALUES ('a'), ('b'), ('c'), ('d')");
if ($path === '/api/n1') {
    $s = $pdo->prepare('SELECT name FROM items WHERE id = ?');
    for ($i = 1; $i <= 4; $i++) {
        $s->execute([$i]);
        $s->fetch(PDO::FETCH_ASSOC);
    }
} else {
    $pdo->query('SELECT id, name FROM items')->fetchAll(PDO::FETCH_ASSOC);
}
echo 'ok';
return true;
PHP
);

$reservePort = static function (): int {
    $srv = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
    if (!$srv) {
        throw new RuntimeException("bind failed: $errstr");
    }
    $name = stream_socket_get_name($srv, false);
    fclose($srv);
    return (int) substr($name, strrpos($name, ':') + 1);
};

$httpGet = static function (int $port, string $path): array {
    $fp = @stream_socket_client("tcp://127.0.0.1:$port", $errno, $errstr, 2.0);
    if (!$fp) {
        return [0, ''];
    }
    stream_set_timeout($fp, 3);
    fwrite($fp, "GET $path HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nConnection: close\r\n\r\n");
    $raw = stream_get_contents($fp);
    fclose($fp);
    if ($raw === false || !str_contains($raw, "\r\n\r\n")) {
        return [0, ''];
    }
    [$hdr, $body] = explode("\r\n\r\n", $raw, 2);
    $status = 0;
    if (preg_match('/^HTTP\/\S+\s+(\d{3})\b/', $hdr, $m)) {
        $status = (int) $m[1];
    }
    return [$status, $body];
};

$procs = [];

try {
    // 1. Invalid --budgets YAML causes inspectord to fail fast with non-zero exit code.
    exec(sprintf('%s --budgets %s --no-http --socket %s --db %s 2>&1',
        escapeshellarg($daemonBin), escapeshellarg($badBudgetFile),
        escapeshellarg($workDir . '/bad.sock'), escapeshellarg($workDir . '/bad.db')), $badOut, $badRc);
    echo 'invalid_yaml_fails=' . ($badRc !== 0 && str_contains(implode("\n", $badOut), 'line 3') ? 'yes' : 'no') . "\n";

    // 2. Start inspectord with valid --budgets
    $dPort = $reservePort();
    $dProc = proc_open(
        [$daemonBin, '--socket', $sock, '--db', $db, '--http', "127.0.0.1:$dPort", '--budgets', $budgetFile, '--quiet'],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $dPipes
    );
    if (!is_resource($dProc)) {
        throw new RuntimeException('failed to start inspectord');
    }
    $procs[] = [$dProc, $dPipes];

    $ready = false;
    $healthBody = '';
    for ($i = 0; $i < 150; $i++) {
        if (file_exists($sock)) {
            [$st, $body] = $httpGet($dPort, '/api/health');
            if ($st === 200 && str_contains($body, '"status":"ok"')) {
                $ready = true;
                $healthBody = $body;
                break;
            }
        }
        usleep(20000);
    }
    $hJson = json_decode($healthBody, true);
    echo 'daemon_ready=' . ($ready ? 'yes' : 'no') . "\n";
    echo 'health_budgets_configured=' . (($hJson['budgets_configured'] ?? false) ? 'yes' : 'no') . "\n";

    // 3. Start php -S sending traces to inspectord over Unix socket
    $pPort = $reservePort();
    $pProc = proc_open(
        [
            PHP_BINARY, '-n',
            '-d', 'extension=' . $extDir . '/pdo.so',
            '-d', 'extension=' . $extDir . '/pdo_sqlite.so',
            '-d', 'extension=' . $extPath,
            '-d', 'inspector.enabled=1',
            '-d', 'inspector.mode=always_on',
            '-d', 'inspector.socket=' . $sock,
            '-d', 'inspector.socket_timeout_ms=500',
            '-S', '127.0.0.1:' . $pPort,
            $router,
        ],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pPipes
    );
    if (!is_resource($pProc)) {
        throw new RuntimeException('failed to start php -S');
    }
    $procs[] = [$pProc, $pPipes];

    for ($i = 0; $i < 100; $i++) {
        $fp = @stream_socket_client("tcp://127.0.0.1:$pPort", $errno, $errstr, 0.2);
        if ($fp) {
            fclose($fp);
            break;
        }
        usleep(20000);
    }

    [$stA,] = $httpGet($pPort, '/api/ok');
    [$stB,] = $httpGet($pPort, '/api/n1');
    if ($stA !== 200 || $stB !== 200) {
        throw new RuntimeException("php -S requests failed: $stA / $stB");
    }

    // Wait for both traces to be ingested
    for ($i = 0; $i < 150; $i++) {
        [$st, $body] = $httpGet($dPort, '/api/health');
        if ($st === 200) {
            $hj = json_decode($body, true);
            if (is_array($hj) && ($hj['traces'] ?? 0) >= 2) {
                break;
            }
        }
        usleep(20000);
    }

    // 4. Verify /api/budgets
    [$stBud, $budBody] = $httpGet($dPort, '/api/budgets?window=all');
    $bud = json_decode($budBody, true);
    echo "budgets_http=$stBud\n";
    echo 'budgets_configured=' . (($bud['configured'] ?? false) ? 'yes' : 'no') . "\n";
    echo 'budgets_status=' . ($bud['status'] ?? '') . "\n";
    $routeStatuses = [];
    foreach (($bud['routes'] ?? []) as $r) {
        $routeStatuses[$r['route']] = $r['status'];
    }
    echo 'route_ok=' . ($routeStatuses['GET /api/ok'] ?? '') . "\n";
    echo 'route_n1=' . ($routeStatuses['GET /api/n1'] ?? '') . "\n";
    echo 'route_unseen=' . ($routeStatuses['GET /api/unseen'] ?? '') . "\n";

    // 5. Verify /api/trends embeds per-endpoint budget badges
    [$stTr, $trBody] = $httpGet($dPort, '/api/trends?window=all');
    $tr = json_decode($trBody, true);
    echo "trends_http=$stTr\n";
    $epBudgets = [];
    foreach (($tr['endpoints'] ?? []) as $ep) {
        $epBudgets[$ep['endpoint']] = $ep['budget']['status'] ?? 'none';
    }
    echo 'trends_ep_ok=' . ($epBudgets['GET /api/ok'] ?? 'missing') . "\n";
    echo 'trends_ep_n1=' . ($epBudgets['GET /api/n1'] ?? 'missing') . "\n";
} finally {
    foreach ($procs as [$p, $pipes]) {
        @proc_terminate($p);
        foreach ($pipes as $pipe) {
            if (is_resource($pipe)) {
                @fclose($pipe);
            }
        }
        @proc_close($p);
    }
    foreach (glob($workDir . '/*') ?: [] as $f) {
        @unlink($f);
    }
    @rmdir($workDir);
}
?>
--EXPECT--
invalid_yaml_fails=yes
daemon_ready=yes
health_budgets_configured=yes
budgets_http=200
budgets_configured=yes
budgets_status=fail
route_ok=pass
route_n1=fail
route_unseen=inconclusive
trends_http=200
trends_ep_ok=pass
trends_ep_n1=fail
