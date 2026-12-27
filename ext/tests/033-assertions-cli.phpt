--TEST--
Inspector CK26.1: CLI performance assertions (--assert, --compare, --format, exit codes 0/1/2/3)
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
?>
--FILE--
<?php
declare(strict_types=1);

$cliBin = realpath(__DIR__ . '/../../build/cli/inspector-dump');
$extPath = realpath(__DIR__ . '/../modules/inspector.so');
$extDir = PHP_EXTENSION_DIR;

$baseDir = sys_get_temp_dir() . '/inspector_ck261_phpt_' . getmypid();
$dirBase = $baseDir . '/base';
$dirReg = $baseDir . '/reg';
$dirNoMem = $baseDir . '/nomem';
$dirEmpty = $baseDir . '/empty';
@mkdir($dirBase, 0777, true);
@mkdir($dirReg, 0777, true);
@mkdir($dirNoMem, 0777, true);
@mkdir($dirEmpty, 0777, true);

// Shared entry script so base and reg represent the same endpoint under comparison.
$appScript = $baseDir . '/app.php';
file_put_contents($appScript, <<<'PHP'
<?php
$pdo = new PDO('sqlite::memory:');
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$pdo->exec('CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)');
$pdo->exec("INSERT INTO items (name) VALUES ('a'), ('b'), ('c'), ('d'), ('e')");

if (getenv('TEST_VARIANT') === 'reg') {
    $stmt = $pdo->prepare('SELECT name FROM items WHERE id = ?');
    for ($i = 1; $i <= 5; $i++) {
        $stmt->execute([$i]);
        $stmt->fetch(PDO::FETCH_ASSOC);
    }
    try {
        $pdo->query('SELECT * FROM nonexistent_ck261_table');
    } catch (Throwable $e) {
    }
    $keep = str_repeat('y', 4 * 1024 * 1024);
    echo strlen($keep) > 0 ? '' : '';
} else {
    $rows = $pdo->query('SELECT id, name FROM items')->fetchAll(PDO::FETCH_ASSOC);
    $keep = str_repeat('x', 64 * 1024);
    echo count($rows) + strlen($keep) > 0 ? '' : '';
}
PHP
);

$emptyScript = $baseDir . '/empty.php';
file_put_contents($emptyScript, "<?php\n");

$runPhp = static function (string $script, string $traceDir, int $memEnabled, string $variant = 'base') use ($extDir, $extPath): string {
    $cmd = sprintf(
        'TEST_VARIANT=%s %s -n -d extension=%s -d extension=%s -d extension=%s ' .
        '-d inspector.enabled=1 -d inspector.mode=always_on -d inspector.memory_enabled=%d ' .
        '-d inspector.trace_dir=%s %s 2>&1',
        escapeshellarg($variant),
        escapeshellarg(PHP_BINARY),
        escapeshellarg($extDir . '/pdo.so'),
        escapeshellarg($extDir . '/pdo_sqlite.so'),
        escapeshellarg($extPath),
        $memEnabled,
        escapeshellarg($traceDir),
        escapeshellarg($script)
    );
    exec($cmd, $out, $rc);
    if ($rc !== 0) {
        throw new RuntimeException("CHILD_FAIL rc=$rc out=" . implode("\n", $out));
    }
    $files = glob($traceDir . '/trace_*.itrace');
    if (empty($files)) {
        throw new RuntimeException("NO_TRACE in $traceDir");
    }
    return $files[0];
};

$runCli = static function (array $args) use ($cliBin): array {
    $cmd = escapeshellarg($cliBin);
    foreach ($args as $a) {
        $cmd .= ' ' . escapeshellarg($a);
    }
    $desc = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];
    $proc = proc_open($cmd, $desc, $pipes);
    if (!is_resource($proc)) {
        throw new RuntimeException('proc_open failed');
    }
    fclose($pipes[0]);
    $stdout = stream_get_contents($pipes[1]);
    $stderr = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $rc = proc_close($proc);
    return [$rc, (string) $stdout, (string) $stderr];
};

try {
    $baseTrace = $runPhp($appScript, $dirBase, 1, 'base');
    $regTrace = $runPhp($appScript, $dirReg, 1, 'reg');
    $noMemTrace = $runPhp($appScript, $dirNoMem, 0, 'base');
    $emptyTrace = $runPhp($emptyScript, $dirEmpty, 1, 'base');

    // 1. Single-trace PASS (exit 0)
    [$rc1, $out1, $err1] = $runCli([
        $baseTrace,
        '--assert', 'n_plus_one == 0',
        '--assert', 'sql_errors == 0',
        '--assert', 'duration <= 30s',
    ]);
    echo "single_pass_rc=$rc1\n";
    echo 'single_pass_header=' . (str_contains($out1, 'Performance Assertion Report') ? 'yes' : 'no') . "\n";
    echo 'single_pass_summary=' . (str_contains($out1, '3 passed, 0 failed') ? 'yes' : 'no') . "\n";

    // 2. Compare-mode FAIL (exit 1) + JSON validation
    [$rc2, $out2, $err2] = $runCli([
        $baseTrace,
        '--compare', $regTrace,
        '--assert', 'new_n_plus_one == 0',
        '--assert', 'new_sql_errors == 0',
        '--assert', 'net_memory.delta <= 1MiB',
        '--assert', 'new_http_errors == 0',
        '--json',
    ]);
    $j2 = json_decode($out2, true);
    echo "compare_fail_rc=$rc2\n";
    echo 'compare_fail_json_ok=' . (is_array($j2) ? 'yes' : 'no') . "\n";
    echo 'compare_fail_mode=' . ($j2['mode'] ?? '') . "\n";
    echo 'compare_fail_status=' . ($j2['status'] ?? '') . "\n";
    echo 'compare_fail_counts=' . ($j2['summary']['passed'] ?? -1) . '/' . ($j2['summary']['failed'] ?? -1) . '/' . ($j2['summary']['inconclusive'] ?? -1) . "\n";

    // 3. Markdown output format includes both endpoints
    [$rc3, $out3, $err3] = $runCli([
        $baseTrace,
        '--compare', $regTrace,
        '--assert', 'new_n_plus_one == 0',
        '--assert', 'new_http_errors == 0',
        '--format', 'markdown',
    ]);
    echo "md_rc=$rc3\n";
    echo 'md_has_table=' . (str_contains($out3, '| Status | Metric | Actual | Threshold | Note |') ? 'yes' : 'no') . "\n";
    echo 'md_has_fail=' . (str_contains($out3, '| **FAIL** | New N+1 (`new_n_plus_one`)') ? 'yes' : 'no') . "\n";
    echo 'md_has_endpoints=' . (str_contains($out3, '(`CLI ' . $appScript . '`)') ? 'yes' : 'no') . "\n";

    // 4. Endpoint mismatch guard: comparing app.php vs empty.php returns INCONCLUSIVE (exit 2)
    //    even with --allow-inconclusive; only --allow-endpoint-mismatch overrides it.
    [$rcMis, $outMis, $errMis] = $runCli([
        $baseTrace,
        '--compare', $emptyTrace,
        '--assert', 'queries.delta <= 0',
        '--format', 'markdown',
    ]);
    echo "mismatch_rc=$rcMis\n";
    echo 'mismatch_has_endpoints=' . (str_contains($outMis, '(`CLI ' . $appScript . '`)') && str_contains($outMis, '(`CLI ' . $emptyScript . '`)') ? 'yes' : 'no') . "\n";

    [$rcMisIncon, $outMisIncon, $errMisIncon] = $runCli([
        $baseTrace,
        '--compare', $emptyTrace,
        '--assert', 'queries.delta <= 0',
        '--allow-inconclusive',
    ]);
    echo "mismatch_allow_incon_rc=$rcMisIncon\n";

    [$rcOv, $outOv, $errOv] = $runCli([
        $baseTrace,
        '--compare', $emptyTrace,
        '--assert', 'queries.delta <= 0',
        '--allow-endpoint-mismatch',
    ]);
    echo "mismatch_override_rc=$rcOv\n";

    // 5. INCONCLUSIVE (exit 2) when memory capture is disabled, and --allow-inconclusive (exit 0)
    [$rc4, $out4, $err4] = $runCli([
        $noMemTrace,
        '--assert', 'net_memory <= 1MiB',
    ]);
    echo "incon_rc=$rc4\n";
    echo 'incon_has_tag=' . (str_contains($out4, 'INCON') && str_contains($out4, '1 inconclusive') ? 'yes' : 'no') . "\n";

    [$rc5, $out5, $err5] = $runCli([
        $noMemTrace,
        '--assert', 'net_memory <= 1MiB',
        '--allow-inconclusive',
    ]);
    echo "allow_incon_rc=$rc5\n";

    // 6. Parse error and missing trace file in assertion mode -> exit 3
    [$rc6, $out6, $err6] = $runCli([
        $baseTrace,
        '--assert', 'duration <= 10',
    ]);
    echo "parse_err_rc=$rc6\n";
    echo 'parse_err_msg=' . (str_contains($err6, 'requires a unit') ? 'yes' : 'no') . "\n";

    [$rc7, $out7, $err7] = $runCli([
        $baseDir . '/does_not_exist.itrace',
        '--assert', 'duration <= 100ms',
    ]);
    echo "io_err_rc=$rc7\n";
} finally {
    foreach ([$dirBase, $dirReg, $dirNoMem, $dirEmpty] as $d) {
        if (is_dir($d)) {
            foreach (glob($d . '/*') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($d);
        }
    }
    @unlink($appScript);
    @unlink($emptyScript);
    @rmdir($baseDir);
}
?>
--EXPECT--
single_pass_rc=0
single_pass_header=yes
single_pass_summary=yes
compare_fail_rc=1
compare_fail_json_ok=yes
compare_fail_mode=compare
compare_fail_status=fail
compare_fail_counts=1/3/0
md_rc=1
md_has_table=yes
md_has_fail=yes
md_has_endpoints=yes
mismatch_rc=2
mismatch_has_endpoints=yes
mismatch_allow_incon_rc=2
mismatch_override_rc=0
incon_rc=2
incon_has_tag=yes
allow_incon_rc=0
parse_err_rc=3
parse_err_msg=yes
io_err_rc=3
