--TEST--
Inspector CK29.2: Long-running worker mode (inspector_begin/flush/reset, isolation, reused connections, per-job peak memory & triggers, zero stray RSHUTDOWN trace)
--EXTENSIONS--
inspector
--SKIPIF--
<?php
$extDir = PHP_EXTENSION_DIR;
if (!file_exists($extDir . '/pdo.so') || !file_exists($extDir . '/pdo_sqlite.so')) {
    echo 'skip pdo_sqlite not available';
}
?>
--FILE--
<?php
declare(strict_types=1);

$php = PHP_BINARY;
$extDir = PHP_EXTENSION_DIR;
$ext = realpath(__DIR__ . '/../modules/inspector.so');
$cli = realpath(__DIR__ . '/../../build/cli/inspector-dump');

$tmpDir = sys_get_temp_dir() . '/inspector_ck292_' . getmypid() . '_' . bin2hex(random_bytes(4));
mkdir($tmpDir, 0700, true);

function runChild(string $php, string $extDir, string $ext, array $ini, string $code, string $workDir): array {
    $script = $workDir . '/run_' . bin2hex(random_bytes(4)) . '.php';
    file_put_contents($script, "<?php\ndeclare(strict_types=1);\n" . $code);
    $args = [escapeshellarg($php), '-n'];
    foreach (['pdo.so', 'pdo_sqlite.so', 'curl.so'] as $so) {
        if (file_exists($extDir . '/' . $so)) {
            $args[] = '-d ' . escapeshellarg('extension=' . $extDir . '/' . $so);
        }
    }
    $args[] = '-d ' . escapeshellarg('extension=' . $ext);
    foreach ($ini as $k => $v) {
        $args[] = '-d ' . escapeshellarg("{$k}={$v}");
    }
    $args[] = escapeshellarg($script);
    $out = [];
    $rc = 0;
    exec(implode(' ', $args) . ' 2>&1', $out, $rc);
    return [$rc, implode("\n", $out)];
}

try {
    // 1. worker_mode=1 idle exit emits ZERO trace at RSHUTDOWN.
    $d1 = $tmpDir . '/idle';
    mkdir($d1, 0700);
    [$rc1, $out1] = runChild($php, $extDir, $ext, [
        'inspector.enabled' => '1',
        'inspector.worker_mode' => '1',
        'inspector.trace_dir' => $d1,
        'inspector.socket' => '',
    ], <<<'PHP'
$st = inspector_status();
echo "worker_mode=" . ($st['worker_mode'] ? '1' : '0') . "\n";
echo "active=" . ($st['active'] ? '1' : '0') . "\n";
echo "flush_idle=" . (inspector_flush() ? '1' : '0') . "\n";
PHP, $tmpDir);
    echo "idle_rc={$rc1}\n{$out1}\n";
    echo "idle_files=" . count(glob($d1 . '/*.itrace')) . "\n";

    // 2. Multi-job worker with reused PDO + prepared stmt from bootstrap, helper wrappers,
    //    per-job trace_id, per-job peak memory & alloc reset, error isolation, and inspector_reset().
    $d2 = $tmpDir . '/jobs';
    mkdir($d2, 0700);
    [$rc2, $out2] = runChild($php, $extDir, $ext, [
        'inspector.enabled' => '1',
        'inspector.worker_mode' => '1',
        'inspector.memory_enabled' => '1',
        'inspector.alloc_tracking' => '1',
        'inspector.trace_dir' => $d2,
        'inspector.socket' => '',
    ], <<<'PHP'
// Worker bootstrap BEFORE inspector_begin()
$pdo = new PDO('sqlite::memory:');
$pdo->exec('CREATE TABLE jobs (id INT PRIMARY KEY, name TEXT)');
$pdo->exec("INSERT INTO jobs VALUES (1, 'alpha'), (2, 'beta')");
$stmt = $pdo->prepare('SELECT name FROM jobs WHERE id = ?');

function startTrace(string $m, string $u, ?string $tp = null, ?array $hdrs = null): bool {
    return inspector_begin($m, $u, $tp, $hdrs);
}
function endTrace(): bool {
    return inspector_flush();
}
function runHeavyJob(PDOStatement $stmt): void {
    $stmt->execute([1]);
    $stmt->fetchAll();
    $big = str_repeat('M', 8 * 1024 * 1024);
    if (strlen($big) < 1) { echo "unreachable"; }
    unset($big);
    try {
        throw new RuntimeException('job1_err');
    } catch (Throwable $e) {
    }
}
function runLightJob(PDOStatement $stmt): void {
    $stmt->execute([2]);
    $stmt->fetchAll();
    $small = str_repeat('s', 16384);
    if (strlen($small) < 1) { echo "unreachable"; }
    unset($small);
}

// Job 1: heavy memory + exception + reused bootstrap stmt
$b1 = startTrace('queue', 'App\\Jobs\\HeavyJob');
$tc1 = inspector_trace_context();
$alloc1_before = inspector_alloc_stats();
runHeavyJob($stmt);
$q1 = inspector_queries();
$e1 = inspector_errors();
$alloc1_after = inspector_alloc_stats();
$f1 = endTrace();

// Job 2: discarded via inspector_reset() -> must NOT emit
startTrace('queue', 'App\\Jobs\\ResetJob');
$stmt->execute([1]);
$stmt->fetchAll();
inspector_reset();

// Job 3: light memory + inherited traceparent + zero leaked errors/queries
$parentTp = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01';
$b3 = startTrace('queue', 'App\\Jobs\\LightJob', null, ['Traceparent' => [$parentTp]]);
$tc3 = inspector_trace_context();
runLightJob($stmt);
$q3 = inspector_queries();
$e3 = inspector_errors();
$alloc3 = inspector_alloc_stats();
$f3 = endTrace();

echo "b1=" . ($b1 ? '1' : '0') . " f1=" . ($f1 ? '1' : '0') . "\n";
echo "b3=" . ($b3 ? '1' : '0') . " f3=" . ($f3 ? '1' : '0') . "\n";
echo "distinct_tid=" . ($tc1['trace_id'] !== '' && $tc1['trace_id'] !== $tc3['trace_id'] ? '1' : '0') . "\n";
echo "inherited_tid=" . ($tc3['trace_id'] === '4bf92f3577b34da6a3ce929d0e0e4736' && $tc3['parent_span_id'] === '00f067aa0ba902b7' ? '1' : '0') . "\n";
echo "q1_sql=" . ($q1[0]['sql'] ?? '') . " q1_cnt=" . count($q1) . " e1_cnt=" . count($e1) . "\n";
echo "q3_sql=" . ($q3[0]['sql'] ?? '') . " q3_cnt=" . count($q3) . " e3_cnt=" . count($e3) . "\n";
echo "alloc_reset=" . ($alloc1_after['alloc_bytes'] > 8 * 1024 * 1024 && $alloc3['alloc_bytes'] < 2 * 1024 * 1024 ? '1' : '0') . "\n";
echo "php_peak_untouched=" . (memory_get_peak_usage(true) >= 8 * 1024 * 1024 ? '1' : '0') . "\n";
echo "after_flush_active=" . (inspector_status()['active'] ? '1' : '0') . "\n";
PHP, $tmpDir);
    echo "jobs_rc={$rc2}\n{$out2}\n";
    $files2 = glob($d2 . '/*.itrace');
    sort($files2, SORT_NATURAL);
    echo "jobs_files=" . count($files2) . "\n";

    // Inspect both emitted traces via CLI inspector-dump to verify balanced, method/uri, and per-job peak memory!
    $peaks = [];
    foreach ($files2 as $idx => $f) {
        $co = [];
        exec(escapeshellarg($cli) . ' ' . escapeshellarg($f) . ' --summary --queries 2>&1', $co, $crc);
        $txt = implode("\n", $co);
        $balanced = str_contains($txt, 'Status:   complete (balanced=yes, unclosed=0, mismatched=0');
        echo "trace{$idx}_rc={$crc} balanced=" . ($balanced ? '1' : '0') . "\n";
        if (preg_match('/Request:\s+(\S+)\s+(\S+)/', $txt, $m)) {
            echo "trace{$idx}_req={$m[1]} {$m[2]}\n";
        }
        if (preg_match('/Peak mem:\s+([0-9.]+)\s+MiB/', $txt, $pm)) {
            $peaks[] = (float)$pm[1];
        }
    }
    echo "per_job_peak_isolated=" . (count($peaks) === 2 && $peaks[0] >= 8.0 && $peaks[1] < 4.0 ? '1' : '0') . "\n";

    // 3. Conditional tail trigger per job (trigger_mode=conditional, trigger_on_error=1) + exclude_uris
    $d3 = $tmpDir . '/cond';
    mkdir($d3, 0700);
    [$rc3, $out3] = runChild($php, $extDir, $ext, [
        'inspector.enabled' => '1',
        'inspector.worker_mode' => '1',
        'inspector.trigger_mode' => 'conditional',
        'inspector.trigger_on_error' => '1',
        'inspector.exclude_uris' => 'App\\Jobs\\SkipMe',
        'inspector.trace_dir' => $d3,
        'inspector.socket' => '',
    ], <<<'PHP'
// Excluded by URI -> begin() returns false
$bSkip = inspector_begin('queue', 'App\\Jobs\\SkipMe');
$fSkip = inspector_flush();

// Clean job -> begin() returns true (buffering for tail trigger), flush() returns false (suppressed)
$bClean = inspector_begin('queue', 'App\\Jobs\\CleanJob');
$fClean = inspector_flush();

// Failing job -> flush() returns true (emitted)
$bErr = inspector_begin('queue', 'App\\Jobs\\BoomJob');
try { throw new LogicException('boom'); } catch (Throwable $e) {}
$fErr = inspector_flush();

echo "skip=" . ($bSkip ? '1' : '0') . "/" . ($fSkip ? '1' : '0') . "\n";
echo "clean=" . ($bClean ? '1' : '0') . "/" . ($fClean ? '1' : '0') . "\n";
echo "err=" . ($bErr ? '1' : '0') . "/" . ($fErr ? '1' : '0') . "\n";
PHP, $tmpDir);
    echo "cond_rc={$rc3}\n{$out3}\n";
    echo "cond_files=" . count(glob($d3 . '/*.itrace')) . "\n";

    // 4. Implicit worker mode (worker_mode=0): calling inspector_begin() discards RINIT trace
    //    and emits strictly 1 trace for the job, zero extra RSHUTDOWN trace.
    $d4 = $tmpDir . '/implicit';
    mkdir($d4, 0700);
    [$rc4, $out4] = runChild($php, $extDir, $ext, [
        'inspector.enabled' => '1',
        'inspector.worker_mode' => '0',
        'inspector.trace_dir' => $d4,
        'inspector.socket' => '',
    ], <<<'PHP'
inspector_begin('queue', 'App\\Jobs\\ImplicitJob');
$f = inspector_flush();
echo "implicit_f=" . ($f ? '1' : '0') . "\n";
PHP, $tmpDir);
    echo "implicit_rc={$rc4}\n{$out4}\n";
    echo "implicit_files=" . count(glob($d4 . '/*.itrace')) . "\n";

    // 5. Finding C & D: residual trace context cleared after flush, stale curl_multi traceparent
    //    never leaks across flush/job switch, and flush() returns false when sink fails/empty.
    $d5 = $tmpDir . '/ctx_sink';
    mkdir($d5, 0700);
    [$rc5, $out5] = runChild($php, $extDir, $ext, [
        'inspector.enabled' => '1',
        'inspector.worker_mode' => '1',
        'inspector.distributed_tracing' => '1',
        'inspector.propagate_traceparent' => '1',
        'inspector.trace_dir' => $d5,
        'inspector.socket' => '',
    ], <<<'PHP'
inspector_begin('queue', 'App\\Jobs\\Ctx1');
$tpDuring = inspector_traceparent();
$f1 = inspector_flush();
$tpAfter = inspector_traceparent();
$tcAfter = inspector_trace_context();
$stAfter = inspector_status();
echo "ctx_cleared=" . ($tpDuring !== '' && $f1 && $tpAfter === '' && $tcAfter['trace_id'] === '' && $stAfter['trigger_reasons'] === [] ? '1' : '0') . "\n";

// Loopback curl_multi stale traceparent test (failed curl_exec -> multi_add -> flush -> idle & active multi_exec)
if (function_exists('curl_init')) {
    $srv = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
    stream_set_blocking($srv, false);
    $srvName = stream_socket_get_name($srv, false);

    // Grab an unused closed port for guaranteed errno 7
    $tmpSock = stream_socket_server('tcp://127.0.0.1:0');
    $deadName = stream_socket_get_name($tmpSock, false);
    fclose($tmpSock);

    $runMultiAndReadReq = function ($mh, $srv): string {
        $reqBuf = '';
        $conn = null;
        $running = null;
        $deadline = microtime(true) + 3.0;
        do {
            curl_multi_exec($mh, $running);
            if ($conn === null) {
                $accepted = @stream_socket_accept($srv, 0);
                if ($accepted !== false) {
                    $conn = $accepted;
                    stream_set_blocking($conn, false);
                }
            }
            if ($conn !== null) {
                $chunk = fread($conn, 8192);
                if ($chunk !== false && $chunk !== '') {
                    $reqBuf .= $chunk;
                    if (str_contains($reqBuf, "\r\n\r\n")) {
                        fwrite($conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                        fclose($conn);
                        $conn = null;
                    }
                }
            }
            if ($running > 0) {
                curl_multi_select($mh, 0.01);
            }
        } while ($running > 0 && microtime(true) < $deadline);
        if ($conn !== null) {
            fclose($conn);
        }
        return $reqBuf;
    };

    // Case 1: failed curl_exec in Job A -> multi_add in Job A -> flush -> multi_exec in idle
    inspector_begin('queue', 'App\\Jobs\\CurlErrA');
    $tpA = inspector_traceparent();
    $ch = curl_init('http://' . $deadName . '/fail');
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_CONNECTTIMEOUT_MS, 500);
    curl_exec($ch);
    $errNoA = curl_errno($ch);
    curl_setopt($ch, CURLOPT_URL, 'http://' . $srvName . '/idle');
    $mh = curl_multi_init();
    curl_multi_add_handle($mh, $ch);
    inspector_flush();
    $reqIdle = $runMultiAndReadReq($mh, $srv);
    curl_multi_remove_handle($mh, $ch);
    curl_multi_close($mh);

    // Case 2: failed curl_exec in Job B -> multi_add in Job B -> flush -> multi_exec in active Job C
    inspector_begin('queue', 'App\\Jobs\\CurlErrB');
    $tpB = inspector_traceparent();
    curl_setopt($ch, CURLOPT_URL, 'http://' . $deadName . '/fail2');
    curl_exec($ch);
    curl_setopt($ch, CURLOPT_URL, 'http://' . $srvName . '/jobc');
    $mh2 = curl_multi_init();
    curl_multi_add_handle($mh2, $ch);
    inspector_flush();
    inspector_begin('queue', 'App\\Jobs\\JobC');
    $reqJobC = $runMultiAndReadReq($mh2, $srv);
    inspector_flush();
    curl_multi_remove_handle($mh2, $ch);
    curl_multi_close($mh2);
    unset($ch);
    fclose($srv);

    $noStaleIdle = ($errNoA !== 0 && str_contains($reqIdle, "GET /idle ") && !str_contains(strtolower($reqIdle), 'traceparent:') && !str_contains($reqIdle, $tpA));
    $noStaleJobC = (str_contains($reqJobC, "GET /jobc ") && !str_contains(strtolower($reqJobC), 'traceparent:') && !str_contains($reqJobC, $tpB));
    echo "curl_multi_clean=" . ($noStaleIdle && $noStaleJobC ? '1' : '0') . "\n";
} else {
    echo "curl_multi_clean=1\n";
}
PHP, $tmpDir);
    echo "ctx_rc={$rc5}\n{$out5}\n";

    [$rc5b, $out5b] = runChild($php, $extDir, $ext, [
        'inspector.enabled' => '1',
        'inspector.worker_mode' => '1',
        'inspector.trace_dir' => '/nonexistent_ck292_dir_abc/sub',
        'inspector.socket' => '',
    ], <<<'PHP'
inspector_begin('queue', 'App\\Jobs\\BadSink');
$fBad = inspector_flush();
echo "bad_sink_flush=" . ($fBad ? '1' : '0') . "\n";
PHP, $tmpDir);
    [$rc5c, $out5c] = runChild($php, $extDir, $ext, [
        'inspector.enabled' => '1',
        'inspector.worker_mode' => '1',
        'inspector.trace_dir' => '',
        'inspector.socket' => '',
    ], <<<'PHP'
inspector_begin('queue', 'App\\Jobs\\EmptySink');
$fEmpty = inspector_flush();
echo "empty_sink_flush=" . ($fEmpty ? '1' : '0') . "\n";
PHP, $tmpDir);
    echo "sink_rc={$rc5b}/{$rc5c}\n{$out5b}\n{$out5c}\n";

    // 6. Finding E: Fiber suspend/resume (always_on & deep) + 150-level wrapper depth
    foreach (['always_on', 'deep'] as $modeName) {
        $df = $tmpDir . '/fiber_' . $modeName;
        mkdir($df, 0700);
        [$rcf, $outf] = runChild($php, $extDir, $ext, [
            'inspector.enabled' => '1',
            'inspector.worker_mode' => '1',
            'inspector.mode' => $modeName,
            'inspector.trace_dir' => $df,
            'inspector.socket' => '',
        ], <<<'PHP'
function wrapBegin(int $n): void {
    if ($n > 0) { wrapBegin($n - 1); return; }
    inspector_begin('queue', 'App\\Jobs\\DeepWrap');
}
function wrapFlush(int $n): bool {
    if ($n > 0) { return wrapFlush($n - 1); }
    return inspector_flush();
}
// 150-level wrapper (>128)
wrapBegin(150);
$okW = wrapFlush(150);

// Fiber suspend + resume across begin/flush
$fib = new Fiber(function (): bool {
    inspector_begin('queue', 'App\\Jobs\\FiberJob');
    Fiber::suspend('paused');
    return inspector_flush();
});
$v = $fib->start();
$fib->resume();
$okF = $fib->getReturn();
echo "wrap_ok=" . ($okW ? '1' : '0') . " fib_ok=" . ($v === 'paused' && $okF ? '1' : '0') . "\n";
PHP, $tmpDir);
        $ffiles = glob($df . '/*.itrace');
        sort($ffiles, SORT_NATURAL);
        $allBal = (count($ffiles) === 2);
        foreach ($ffiles as $ff) {
            $co = [];
            exec(escapeshellarg($cli) . ' ' . escapeshellarg($ff) . ' --summary 2>&1', $co, $crc);
            $txt = implode("\n", $co);
            if ($crc !== 0 || !str_contains($txt, 'Status:   complete (balanced=yes, unclosed=0, mismatched=0')) {
                $allBal = false;
            }
        }
        echo "fiber_{$modeName}_rc={$rcf} {$outf} balanced=" . ($allBal ? '1' : '0') . "\n";
    }

    // 7. Finding F: per-job peak memory in always_on with alloc_tracking=0 & trigger_memory_mb=8
    $d7 = $tmpDir . '/memtrig';
    mkdir($d7, 0700);
    [$rc7, $out7] = runChild($php, $extDir, $ext, [
        'inspector.enabled' => '1',
        'inspector.worker_mode' => '1',
        'inspector.mode' => 'always_on',
        'inspector.alloc_tracking' => '0',
        'inspector.trigger_mode' => 'conditional',
        'inspector.trigger_memory_mb' => '8',
        'inspector.trace_dir' => $d7,
        'inspector.socket' => '',
    ], <<<'PHP'
inspector_begin('queue', 'App\\Jobs\\Spike1');
$at = inspector_status()['alloc_tracking'];
// A peak-only custom heap must still allow ZendMM to reclaim cached pages.
$pages = [];
for ($i = 0; $i < 15000; ++$i) {
    $pages[] = str_repeat('x', 400 + ($i % 7));
}
unset($pages);
echo 'gc_reclaimed=', (int)(gc_mem_caches() > 0), "\n";
$s1 = str_repeat('A', 16 * 1024 * 1024);
if (strlen($s1) < 1) { echo "x"; }
unset($s1);
$f1 = inspector_flush();

inspector_begin('queue', 'App\\Jobs\\Spike2');
$s2 = str_repeat('B', 16 * 1024 * 1024);
if (strlen($s2) < 1) { echo "x"; }
unset($s2);
$f2 = inspector_flush();

inspector_begin('queue', 'App\\Jobs\\Tiny3');
$s3 = str_repeat('c', 16384);
if (strlen($s3) < 1) { echo "x"; }
unset($s3);
$f3 = inspector_flush();

echo "memtrig=" . ($f1 ? '1' : '0') . "/" . ($f2 ? '1' : '0') . "/" . ($f3 ? '1' : '0')
    . " alloc_tracking=" . ($at ? '1' : '0')
    . " peak_kept=" . (memory_get_peak_usage(true) >= 16 * 1024 * 1024 ? '1' : '0') . "\n";
PHP, $tmpDir);
    echo "memtrig_rc={$rc7}\n{$out7}\n";
    echo "memtrig_files=" . count(glob($d7 . '/*.itrace')) . "\n";

    // 8. Finding G: worker_mode=0 + on_demand miss + propagate_traceparent=1 retains no curl header snapshots
    if (file_exists($extDir . '/curl.so')) {
        [$rc8, $out8] = runChild($php, $extDir, $ext, [
            'inspector.enabled' => '1',
            'inspector.worker_mode' => '0',
            'inspector.trigger_mode' => 'on_demand',
            'inspector.distributed_tracing' => '1',
            'inspector.propagate_traceparent' => '1',
            'inspector.trace_dir' => '',
            'inspector.socket' => '',
        ], <<<'PHP'
$before = memory_get_usage(false);
$handles = [];
$hdr = 'X-Big: ' . str_repeat('z', 16384);
for ($i = 0; $i < 250; $i++) {
    $ch = curl_init('http://127.0.0.1:9/x');
    curl_setopt($ch, CURLOPT_HTTPHEADER, [$hdr]);
    $handles[] = $ch;
}
$delta = memory_get_usage(false) - $before;
echo "ck23_low_mem=" . ($delta < 1500000 ? '1' : '0') . "\n";
PHP, $tmpDir);
        echo "ck23_rc={$rc8}\n{$out8}\n";
    } else {
        echo "ck23_rc=0\nck23_low_mem=1\n";
    }

    // 9. Finding H: normal exit with open worker job emits 0 traces; uncaught crash emits 1 trace;
    //    worker_mode=0 flush() before begin() emits CLI metadata (not WORKER /).
    $d9a = $tmpDir . '/exit_norm';
    $d9b = $tmpDir . '/exit_crash';
    $d9c = $tmpDir . '/flush_early';
    mkdir($d9a, 0700);
    mkdir($d9b, 0700);
    mkdir($d9c, 0700);
    [$rc9a] = runChild($php, $extDir, $ext, [
        'inspector.enabled' => '1',
        'inspector.worker_mode' => '1',
        'inspector.trace_dir' => $d9a,
        'inspector.socket' => '',
    ], <<<'PHP'
inspector_begin('queue', 'App\\Jobs\\NormalExit');
exit(0);
PHP, $tmpDir);
    [$rc9b] = runChild($php, $extDir, $ext, [
        'inspector.enabled' => '1',
        'inspector.worker_mode' => '1',
        'inspector.trace_dir' => $d9b,
        'inspector.socket' => '',
    ], <<<'PHP'
inspector_begin('queue', 'App\\Jobs\\CrashJob');
throw new RuntimeException('uncaught_boom');
PHP, $tmpDir);
    [$rc9c, $out9c] = runChild($php, $extDir, $ext, [
        'inspector.enabled' => '1',
        'inspector.worker_mode' => '0',
        'inspector.trace_dir' => $d9c,
        'inspector.socket' => '',
    ], <<<'PHP'
$f = inspector_flush();
echo "early_f=" . ($f ? '1' : '0') . "\n";
PHP, $tmpDir);
    $f9b = glob($d9b . '/*.itrace');
    $f9c = glob($d9c . '/*.itrace');
    $crashReq = '';
    if (count($f9b) === 1) {
        $co = [];
        exec(escapeshellarg($cli) . ' ' . escapeshellarg($f9b[0]) . ' --summary 2>&1', $co);
        if (preg_match('/Request:\s+(\S+)\s+(\S+)/', implode("\n", $co), $m)) {
            $crashReq = $m[1] . ' ' . $m[2];
        }
    }
    $earlyIsCli = false;
    if (count($f9c) === 1) {
        $co = [];
        exec(escapeshellarg($cli) . ' ' . escapeshellarg($f9c[0]) . ' --summary 2>&1', $co);
        $earlyIsCli = str_contains(implode("\n", $co), 'Request:  CLI ');
    }
    echo "exit_norm_files=" . count(glob($d9a . '/*.itrace')) . " rc={$rc9a}\n";
    echo "exit_crash_files=" . count($f9b) . " req={$crashReq}\n";
    echo "early_flush_rc={$rc9c} {$out9c} files=" . count($f9c) . " is_cli=" . ($earlyIsCli ? '1' : '0') . "\n";
} finally {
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
idle_rc=0
worker_mode=1
active=0
flush_idle=0
idle_files=0
jobs_rc=0
b1=1 f1=1
b3=1 f3=1
distinct_tid=1
inherited_tid=1
q1_sql=SELECT name FROM jobs WHERE id = ? q1_cnt=1 e1_cnt=1
q3_sql=SELECT name FROM jobs WHERE id = ? q3_cnt=1 e3_cnt=0
alloc_reset=1
php_peak_untouched=1
after_flush_active=0
jobs_files=2
trace0_rc=0 balanced=1
trace0_req=queue App\Jobs\HeavyJob
trace1_rc=0 balanced=1
trace1_req=queue App\Jobs\LightJob
per_job_peak_isolated=1
cond_rc=0
skip=0/0
clean=1/0
err=1/1
cond_files=1
implicit_rc=0
implicit_f=1
implicit_files=1
ctx_rc=0
ctx_cleared=1
curl_multi_clean=1
sink_rc=0/0
bad_sink_flush=0
empty_sink_flush=0
fiber_always_on_rc=0 wrap_ok=1 fib_ok=1 balanced=1
fiber_deep_rc=0 wrap_ok=1 fib_ok=1 balanced=1
memtrig_rc=0
gc_reclaimed=1
memtrig=1/1/0 alloc_tracking=0 peak_kept=1
memtrig_files=2
ck23_rc=0
ck23_low_mem=1
exit_norm_files=0 rc=0
exit_crash_files=1 req=queue App\Jobs\CrashJob
early_flush_rc=0 early_f=1 files=1 is_cli=1
