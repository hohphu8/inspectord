--TEST--
Inspector CK26.2: Multi-trace batch comparison (--warmup, --route) and .inspector.yml route budgets (--config)
--EXTENSIONS--
inspector
--SKIPIF--
<?php
$extDir = PHP_EXTENSION_DIR;
if (!file_exists($extDir . '/pdo.so') || !file_exists($extDir . '/pdo_sqlite.so')) {
    die('skip pdo_sqlite extension not available in ' . $extDir);
}
$cli = realpath(__DIR__ . '/../../build/cli/inspector-dump');
if (!$cli || !is_executable($cli)) {
    die('skip inspector-dump binary not built');
}
if (!function_exists('proc_open')) {
    die('skip proc_open unavailable');
}
?>
--FILE--
<?php
declare(strict_types=1);

$cliBin = realpath(__DIR__ . '/../../build/cli/inspector-dump');
$extPath = realpath(__DIR__ . '/../modules/inspector.so');
$extDir = PHP_EXTENSION_DIR;

$workDir = sys_get_temp_dir() . '/inspector_ck262_phpt_' . getmypid();
$baseDir = $workDir . '/base';
$targetDir = $workDir . '/target';
@mkdir($baseDir, 0777, true);
@mkdir($targetDir, 0777, true);

$router = $workDir . '/router.php';
file_put_contents($router, <<<'PHP'
<?php
$uri = $_SERVER['REQUEST_URI'] ?? '/';
$path = strtok($uri, '?');
$sleepUs = isset($_GET['sleep_us']) ? (int) $_GET['sleep_us'] : 0;
if ($sleepUs > 0) {
    usleep($sleepUs);
}
if ($path === '/api/health') {
    echo 'ok';
    return true;
}
$pdo = new PDO('sqlite::memory:');
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$pdo->exec('CREATE TABLE posts (id INTEGER PRIMARY KEY, title TEXT)');
$pdo->exec("INSERT INTO posts (title) VALUES ('a'), ('b'), ('c'), ('d')");
if (isset($_GET['mode']) && $_GET['mode'] === 'n1') {
    $s = $pdo->prepare('SELECT title FROM posts WHERE id = ?');
    for ($i = 1; $i <= 4; $i++) {
        $s->execute([$i]);
        $s->fetch(PDO::FETCH_ASSOC);
    }
} else {
    $pdo->query('SELECT id, title FROM posts')->fetchAll(PDO::FETCH_ASSOC);
}
echo 'posts';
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

$startServer = static function (string $traceDir, int $port) use ($extDir, $extPath, $router) {
    $cmd = [
        PHP_BINARY, '-n',
        '-d', 'extension=' . $extDir . '/pdo.so',
        '-d', 'extension=' . $extDir . '/pdo_sqlite.so',
        '-d', 'extension=' . $extPath,
        '-d', 'inspector.enabled=1',
        '-d', 'inspector.mode=always_on',
        '-d', 'inspector.memory_enabled=1',
        '-d', 'inspector.trace_dir=' . $traceDir,
        '-S', '127.0.0.1:' . $port,
        $router,
    ];
    $proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) {
        throw new RuntimeException('failed to start php -S');
    }
    for ($i = 0; $i < 100; $i++) {
        $fp = @stream_socket_client("tcp://127.0.0.1:$port", $errno, $errstr, 0.2);
        if ($fp) {
            fclose($fp);
            return [$proc, $pipes];
        }
        usleep(20000);
    }
    proc_terminate($proc);
    proc_close($proc);
    throw new RuntimeException("php -S on port $port did not become ready");
};

$httpReq = static function (int $port, string $method, string $path): void {
    $fp = @stream_socket_client("tcp://127.0.0.1:$port", $errno, $errstr, 2.0);
    if (!$fp) {
        throw new RuntimeException("HTTP connect failed: $errstr");
    }
    stream_set_timeout($fp, 3);
    fwrite($fp, "$method $path HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nConnection: close\r\n\r\n");
    $raw = stream_get_contents($fp);
    fclose($fp);
    if ($raw === false || !str_contains($raw, ' 200 ')) {
        throw new RuntimeException("HTTP $method $path failed: " . substr((string) $raw, 0, 120));
    }
    usleep(5000);
};

$runCli = static function (array $args) use ($cliBin): array {
    $cmd = escapeshellarg($cliBin);
    foreach ($args as $a) {
        $cmd .= ' ' . escapeshellarg($a);
    }
    $proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) {
        throw new RuntimeException('proc_open cli failed');
    }
    fclose($pipes[0]);
    $stdout = (string) stream_get_contents($pipes[1]);
    $stderr = (string) stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $rc = proc_close($proc);
    return [$rc, $stdout, $stderr];
};

$cfgPass = $workDir . '/pass.yml';
file_put_contents($cfgPass, <<<'YAML'
version: 1

defaults:
  warmup: 1
  min_samples: 2
  max_uncaught_errors: 0
  assertions:
    - "n_plus_one == 0"
  compare:
    - "new_n_plus_one == 0"

routes:
  "GET /api/posts":
    p95_duration: 20s
    max_queries: 10
    assertions:
      - "sql_errors == 0"
      - "error_rate == 0%"

  "POST /api/health":
    warmup: 0
    min_samples: 1
    p95_duration: 20s
YAML
);

$cfgBad = $workDir . '/bad.yml';
file_put_contents($cfgBad, "version: 1\ndefaults:\n  bogus_option: 123\n");

$servers = [];

try {
    $pBase = $reservePort();
    $servers[] = $startServer($baseDir, $pBase);
    $httpReq($pBase, 'GET', '/api/posts?page=1&sleep_us=30000');
    $httpReq($pBase, 'GET', '/api/posts?page=2&sleep_us=1000');
    $httpReq($pBase, 'GET', '/api/posts?page=3&sleep_us=1000');
    $httpReq($pBase, 'GET', '/api/posts?page=4&sleep_us=1000');
    $httpReq($pBase, 'POST', '/api/health');

    $pTarget = $reservePort();
    $servers[] = $startServer($targetDir, $pTarget);
    $httpReq($pTarget, 'GET', '/api/posts?page=1&sleep_us=30000');
    $httpReq($pTarget, 'GET', '/api/posts?page=2&sleep_us=1000');
    $httpReq($pTarget, 'GET', '/api/posts?page=3&sleep_us=1000');
    $httpReq($pTarget, 'GET', '/api/posts?page=4&mode=n1&sleep_us=1000');
    $httpReq($pTarget, 'POST', '/api/health');

    // Stop HTTP servers so all trace files are completely flushed to disk.
    foreach ($servers as [$sp, $spipes]) {
        proc_terminate($sp);
        foreach ($spipes as $pipe) {
            if (is_resource($pipe)) {
                fclose($pipe);
            }
        }
        proc_close($sp);
    }
    $servers = [];

    // 1. Directory batch single PASS with --warmup 1 and --route filter
    [$rc1, $out1, $err1] = $runCli([
        $baseDir,
        '--warmup', '1',
        '--route', 'GET /api/posts',
        '--assert', 'duration.p95 <= 20s',
        '--assert', 'n_plus_one == 0',
        '--assert', 'error_rate == 0%',
        '--json',
    ]);
    $j1 = json_decode($out1, true);
    echo "batch_pass_rc=$rc1\n";
    echo 'batch_pass_samples=' . ($j1['batch']['target_samples'] ?? -1) . '/' . ($j1['batch']['warmup_trimmed'] ?? -1) . "\n";

    // 2. Directory batch compare catches N+1 introduced in 1 of 3 post-warmup traces
    [$rc2, $out2, $err2] = $runCli([
        $baseDir,
        '--compare', $targetDir,
        '--warmup', '1',
        '--route', 'GET /api/posts',
        '--assert', 'new_n_plus_one == 0',
        '--assert', 'new_sql_errors == 0',
        '--json',
    ]);
    $j2 = json_decode($out2, true);
    echo "batch_cmp_rc=$rc2\n";
    echo 'batch_cmp_samples=' . ($j2['batch']['base_samples'] ?? -1) . '/' . ($j2['batch']['target_samples'] ?? -1) . "\n";
    echo 'batch_cmp_new_n1=' . ($j2['results'][0]['actual'] ?? -1) . "\n";

    // 3. Budget config PASS on baseDir (both routes pass)
    [$rc3, $out3, $err3] = $runCli([
        $baseDir,
        '--config', $cfgPass,
        '--format', 'markdown',
    ]);
    echo "budget_base_rc=$rc3\n";
    echo 'budget_base_routes=' . (str_contains($out3, '### `GET /api/posts`') && str_contains($out3, '### `POST /api/health`') ? 'yes' : 'no') . "\n";

    // 4. Budget config compare FAIL on baseDir vs targetDir (N+1 breaks both max_n_plus_one and new_n_plus_one)
    [$rc4, $out4, $err4] = $runCli([
        $baseDir,
        '--compare', $targetDir,
        '--config', $cfgPass,
        '--json',
    ]);
    $j4 = json_decode($out4, true);
    echo "budget_cmp_rc=$rc4\n";
    echo 'budget_cmp_mode=' . ($j4['mode'] ?? '') . "\n";
    echo 'budget_cmp_status=' . ($j4['status'] ?? '') . "\n";
    echo 'budget_cmp_route0_status=' . ($j4['routes'][0]['status'] ?? '') . "\n";
    echo 'budget_cmp_route1_status=' . ($j4['routes'][1]['status'] ?? '') . "\n";

    // 5. Excess warmup leaves 0 samples -> INCONCLUSIVE (exit 2)
    [$rc5, $out5, $err5] = $runCli([
        $baseDir,
        '--warmup', '10',
        '--route', 'GET /api/posts',
        '--assert', 'duration.p95 <= 10s',
    ]);
    echo "warmup_incon_rc=$rc5\n";

    // 6. Invalid YAML config -> exit 3 with line number
    [$rc6, $out6, $err6] = $runCli([
        $baseDir,
        '--config', $cfgBad,
    ]);
    echo "bad_yaml_rc=$rc6\n";
    echo 'bad_yaml_line=' . (str_contains($err6, 'line 3') ? 'yes' : 'no') . "\n";
} finally {
    foreach ($servers as [$sp, $spipes]) {
        @proc_terminate($sp);
        foreach ($spipes as $pipe) {
            if (is_resource($pipe)) {
                @fclose($pipe);
            }
        }
        @proc_close($sp);
    }
    foreach ([$baseDir, $targetDir] as $d) {
        if (is_dir($d)) {
            foreach (glob($d . '/*') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($d);
        }
    }
    @unlink($router);
    @unlink($cfgPass);
    @unlink($cfgBad);
    @rmdir($workDir);
}
?>
--EXPECT--
batch_pass_rc=0
batch_pass_samples=3/1
batch_cmp_rc=1
batch_cmp_samples=3/3
batch_cmp_new_n1=1
budget_base_rc=0
budget_base_routes=yes
budget_cmp_rc=1
budget_cmp_mode=budget_compare
budget_cmp_status=fail
budget_cmp_route0_status=fail
budget_cmp_route1_status=pass
warmup_incon_rc=2
bad_yaml_rc=3
bad_yaml_line=yes
