--TEST--
Inspector CK27.2: .itrace v9 allocator codec, CLI (--sort-alloc, --compare, --assert, --insights), and daemon API parity
--SKIPIF--
<?php
if (!extension_loaded('inspector')) echo 'skip inspector extension not loaded';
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

$tmp = sys_get_temp_dir() . '/inspector_ck272_' . getmypid();
$dirBase = $tmp . '/base';
$dirChurn = $tmp . '/churn';
$dirNoAlloc = $tmp . '/noalloc';
@mkdir($dirBase, 0777, true);
@mkdir($dirChurn, 0777, true);
@mkdir($dirNoAlloc, 0777, true);

$script = $tmp . '/workload.php';
file_put_contents($script, <<<'PHP'
<?php
function smallWork(): int {
    $s = str_repeat('a', 64 * 1024);
    $n = strlen($s);
    unset($s);
    return $n;
}
function heavyChurn(int $rounds): int {
    $total = 0;
    for ($i = 0; $i < $rounds; $i++) {
        $buf = str_repeat('X', 2 * 1024 * 1024);
        $total += strlen($buf);
        unset($buf);
    }
    return $total;
}
smallWork();
$rounds = (int)(getenv('CHURN_ROUNDS') ?: '0');
if ($rounds > 0) {
    heavyChurn($rounds);
}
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
    // 1. Capture base (clean), churn (12 MiB transient churn, net ~ 0), and noalloc (.itrace v9 without alloc)
    [$rc1] = $runCmd([$php, '-n', '-d', "extension=$ext", '-d', 'inspector.enabled=1',
        '-d', 'inspector.mode=always_on', '-d', 'inspector.alloc_tracking=1',
        '-d', 'inspector.socket=', '-d', "inspector.trace_dir=$dirBase", $script], ['CHURN_ROUNDS' => '0']);
    [$rc2] = $runCmd([$php, '-n', '-d', "extension=$ext", '-d', 'inspector.enabled=1',
        '-d', 'inspector.mode=always_on', '-d', 'inspector.alloc_tracking=1',
        '-d', 'inspector.socket=', '-d', "inspector.trace_dir=$dirChurn", $script], ['CHURN_ROUNDS' => '6']);
    [$rc3] = $runCmd([$php, '-n', '-d', "extension=$ext", '-d', 'inspector.enabled=1',
        '-d', 'inspector.mode=always_on', '-d', 'inspector.alloc_tracking=0',
        '-d', 'inspector.socket=', '-d', "inspector.trace_dir=$dirNoAlloc", $script], ['CHURN_ROUNDS' => '0']);

    $baseFile = glob($dirBase . '/*.itrace')[0] ?? '';
    $churnFile = glob($dirChurn . '/*.itrace')[0] ?? '';
    $noAllocFile = glob($dirNoAlloc . '/*.itrace')[0] ?? '';
    echo 'captured=' . (($rc1 === 0 && $rc2 === 0 && $rc3 === 0 && $baseFile && $churnFile && $noAllocFile) ? 'yes' : 'no') . "\n";

    // 2. CLI summary + --sort-alloc + --tree on v9 trace
    [$rcSum, $outSum] = $runCmd([$cli, $churnFile, '--summary', '--sort-alloc', '--tree']);
    echo "cli_sum_rc=$rcSum\n";
    echo 'cli_v9=' . (str_contains($outSum, 'Trace v9') ? 'yes' : 'no') . "\n";
    echo 'cli_has_alloc_line=' . (str_contains($outSum, 'Alloc:') && str_contains($outSum, 'freed') ? 'yes' : 'no') . "\n";
    echo 'cli_has_alloc_cols=' . (str_contains($outSum, 'SELF_ALLOC') && str_contains($outSum, 'heavyChurn') ? 'yes' : 'no') . "\n";
    echo 'cli_tree_alloc=' . (str_contains($outSum, 'self_alloc=') ? 'yes' : 'no') . "\n";

    // 3. CLI --insights --json catches transient churn (mem.churn, high confidence)
    [$rcIns, $outIns] = $runCmd([$cli, $churnFile, '--insights', '--json']);
    $cliDiag = json_decode($outIns, true);
    $foundHighChurn = false;
    foreach ($cliDiag['diagnostics'] ?? [] as $d) {
        if (($d['rule_id'] ?? '') === 'mem.churn' && ($d['confidence'] ?? '') === 'high') {
            $foundHighChurn = true;
        }
    }
    echo "cli_ins_rc=$rcIns high_churn=" . ($foundHighChurn ? 'yes' : 'no') . "\n";

    // 4. CLI --compare and --assert on alloc_bytes
    [$rcCmp, $outCmp] = $runCmd([$cli, $baseFile, '--compare', $churnFile]);
    echo "cli_cmp_rc=$rcCmp cmp_has_alloc=" . (str_contains($outCmp, 'Alloc:') ? 'yes' : 'no') . "\n";

    [$rcGateFail] = $runCmd([$cli, $baseFile, '--compare', $churnFile,
        '--assert', 'alloc_bytes.delta <= 2MiB',
        '--assert', 'alloc_bytes <= 5MiB']);
    echo "gate_fail_rc=$rcGateFail\n";

    [$rcGatePass] = $runCmd([$cli, $baseFile, '--compare', $churnFile,
        '--assert', 'alloc_bytes.delta <= 32MiB',
        '--assert', 'freed_bytes >= 10MiB']);
    echo "gate_pass_rc=$rcGatePass\n";

    [$rcGateInc] = $runCmd([$cli, $noAllocFile, '--assert', 'alloc_bytes <= 10MiB']);
    echo "gate_incon_rc=$rcGateInc\n";

    // 5. Live daemon ingest over AF_UNIX socket + /api/traces, /api/traces/{id}, /api/traces/{id}/diagnosis
    $port = 19000 + (getmypid() % 10000);
    $daemonProc = proc_open(
        [$daemonBin, '--socket', $sock, '--db', $db, '--http', "127.0.0.1:$port", '--quiet'],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $daemonPipes
    );
    $ready = false;
    for ($i = 0; $i < 60; $i++) {
        $h = @file_get_contents("http://127.0.0.1:$port/api/health");
        if ($h !== false && str_contains($h, '"status":"ok"')) {
            $ready = true;
            break;
        }
        usleep(50000);
    }
    if (!$ready) {
        throw new RuntimeException('daemon did not become ready');
    }

    [$rcLive] = $runCmd([$php, '-n', '-d', "extension=$ext", '-d', 'inspector.enabled=1',
        '-d', 'inspector.mode=always_on', '-d', 'inspector.alloc_tracking=1',
        '-d', "inspector.socket=$sock", $script], ['CHURN_ROUNDS' => '6']);

    $traces = [];
    for ($i = 0; $i < 40; $i++) {
        $raw = @file_get_contents("http://127.0.0.1:$port/api/traces?limit=5");
        $j = $raw !== false ? json_decode($raw, true) : null;
        if (!empty($j['traces'])) {
            $traces = $j['traces'];
            break;
        }
        usleep(50000);
    }
    $tid = $traces[0]['id'] ?? 0;
    $hasAllocList = (bool)($traces[0]['has_alloc'] ?? false);
    $det = json_decode((string)@file_get_contents("http://127.0.0.1:$port/api/traces/$tid"), true);
    $apiDiag = json_decode((string)@file_get_contents("http://127.0.0.1:$port/api/traces/$tid/diagnosis"), true);

    $an = $det['analysis'] ?? [];
    $apiHighChurn = false;
    foreach ($apiDiag['diagnostics'] ?? [] as $d) {
        if (($d['rule_id'] ?? '') === 'mem.churn' && ($d['confidence'] ?? '') === 'high') {
            $apiHighChurn = true;
        }
    }
    echo "daemon_live_rc=$rcLive has_alloc_list=" . ($hasAllocList ? 'yes' : 'no')
        . ' total_alloc_ok=' . ((($an['total_alloc_bytes'] ?? 0) >= 12 * 1024 * 1024 && ($an['total_freed_bytes'] ?? 0) >= 12 * 1024 * 1024) ? 'yes' : 'no')
        . ' api_high_churn=' . ($apiHighChurn ? 'yes' : 'no') . "\n";
} finally {
    if (is_resource($daemonProc)) {
        @proc_terminate($daemonProc);
        foreach ($daemonPipes as $p) {
            if (is_resource($p)) @fclose($p);
        }
        @proc_close($daemonProc);
    }
    foreach ([$dirBase, $dirChurn, $dirNoAlloc] as $d) {
        if (is_dir($d)) {
            foreach (glob($d . '/*') ?: [] as $f) @unlink($f);
            @rmdir($d);
        }
    }
    foreach ([$script, $sock, $sock . '.lock', $db, $db . '-wal', $db . '-shm'] as $f) {
        @unlink($f);
    }
    @rmdir($tmp);
}
?>
--EXPECT--
captured=yes
cli_sum_rc=0
cli_v9=yes
cli_has_alloc_line=yes
cli_has_alloc_cols=yes
cli_tree_alloc=yes
cli_ins_rc=0 high_churn=yes
cli_cmp_rc=0 cmp_has_alloc=yes
gate_fail_rc=1
gate_pass_rc=0
gate_incon_rc=2
daemon_live_rc=0 has_alloc_list=yes total_alloc_ok=yes api_high_churn=yes
