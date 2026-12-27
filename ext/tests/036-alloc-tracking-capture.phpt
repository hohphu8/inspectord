--TEST--
Inspector CK27.1: ZendMM allocator tracking captures churn, erealloc, gc_mem_caches, Fibers, OOM, USE_ZEND_ALLOC=0, and truncation cleanly
--SKIPIF--
<?php
if (!extension_loaded('inspector')) echo 'skip inspector extension not loaded';
?>
--FILE--
<?php
declare(strict_types=1);

$php = PHP_BINARY;
$ext = __DIR__ . '/../modules/inspector.so';

$run = function (array $iniFlags, string $code, array $envExtra = []) use ($php, $ext): array {
    $cmd = [$php, '-n', '-d', 'extension=' . $ext];
    foreach ($iniFlags as $flag) {
        $cmd[] = '-d';
        $cmd[] = $flag;
    }
    $cmd[] = '-r';
    $cmd[] = $code;

    $env = $_ENV;
    foreach ($_SERVER as $k => $v) {
        if (is_string($v) && !isset($env[$k])) {
            $env[$k] = $v;
        }
    }
    foreach ($envExtra as $k => $v) {
        $env[$k] = $v;
    }

    $desc = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];
    $proc = proc_open($cmd, $desc, $pipes, null, $env);
    fclose($pipes[0]);
    $stdout = stream_get_contents($pipes[1]);
    $stderr = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $rc = proc_close($proc);
    return [$rc, trim((string)$stdout), trim((string)$stderr)];
};

// 1. Default alloc_tracking=0: zero custom handler, compact 8-field inspector_events()
[$rc1, $out1] = $run(
    ['inspector.enabled=1', 'inspector.mode=always_on', 'inspector.socket='],
    '
    function noop() { return 1; }
    noop();
    $st = inspector_status();
    $as = inspector_alloc_stats();
    $samples = inspector_alloc_samples();
    $evs = inspector_events();
    echo "off_active=" . ($as["active"] ? 1 : 0)
        . " status_alloc=" . ($st["alloc_tracking"] ? 1 : 0)
        . " mem=" . ($st["memory_enabled"] ? 1 : 0)
        . " samples=" . count($samples)
        . " ev_keys=" . count($evs[0])
        . " has_mem_key=" . (array_key_exists("memory_bytes", $evs[0]) ? 1 : 0);
    '
);
echo "case1_rc=$rc1 $out1\n";

// 2. alloc_tracking=1 (even with memory_enabled=0): churn + erealloc + gc_mem_caches + Fibers + invariant
[$rc2, $out2] = $run(
    ['inspector.enabled=1', 'inspector.mode=always_on', 'inspector.alloc_tracking=1', 'inspector.socket='],
    '
    function transientChurn(): void {
        for ($i = 0; $i < 4; $i++) {
            $buf = str_repeat("A", 1024 * 1024);
            unset($buf);
        }
    }
    function growingRealloc(): string {
        $s = "";
        for ($i = 0; $i < 200; $i++) {
            $s .= str_repeat("B", 4096);
        }
        return $s;
    }
    function fiberAlloc(): void {
        $f = new Fiber(function (): void {
            $x = str_repeat("F", 512 * 1024);
            Fiber::suspend();
            unset($x);
        });
        $f->start();
        $f->resume();
    }

    $s0 = inspector_alloc_stats();
    transientChurn();
    $s1 = inspector_alloc_stats();
    $churnAlloc = $s1["alloc_bytes"] - $s0["alloc_bytes"];
    $churnFreed = $s1["freed_bytes"] - $s0["freed_bytes"];
    $churnNet = $s1["net_memory_bytes"] - $s0["net_memory_bytes"];

    $r0 = inspector_alloc_stats();
    $big = growingRealloc();
    $r1 = inspector_alloc_stats();
    $reallocAlloc = $r1["alloc_bytes"] - $r0["alloc_bytes"];
    unset($big);

    $gcFreed = gc_mem_caches();
    $afterGc0 = inspector_alloc_stats();
    $postGc = str_repeat("Z", 512 * 1024);
    $afterGc1 = inspector_alloc_stats();
    $postGcAlloc = $afterGc1["alloc_bytes"] - $afterGc0["alloc_bytes"];
    unset($postGc);

    fiberAlloc();

    $final = inspector_alloc_stats();
    $st = inspector_status();
    $evs = inspector_events();
    $samples = inspector_alloc_samples();

    $invDiff = ($final["alloc_bytes"] - $final["freed_bytes"]) - $final["net_memory_bytes"];
    $monotonic = true;
    for ($i = 1; $i < count($samples); $i++) {
        if ($samples[$i][0] < $samples[$i - 1][0] || $samples[$i][1] < $samples[$i - 1][1]) {
            $monotonic = false;
            break;
        }
    }
    $peakOk = memory_get_peak_usage(false) >= 1024 * 1024 && memory_get_peak_usage(false) < $churnAlloc;
    $usageOk = memory_get_usage(false) > 0;

    echo "active=" . ($final["active"] ? 1 : 0)
        . " st_alloc=" . ($st["alloc_tracking"] ? 1 : 0)
        . " st_mem=" . ($st["memory_enabled"] ? 1 : 0)
        . " churn_ok=" . (($churnAlloc >= 4 * 1024 * 1024 && $churnFreed >= 4 * 1024 * 1024 && abs($churnNet) < 65536) ? 1 : 0)
        . " realloc_ok=" . ($reallocAlloc >= 800 * 1024 ? 1 : 0)
        . " post_gc_ok=" . ($postGcAlloc >= 512 * 1024 ? 1 : 0)
        . " inv=" . $invDiff
        . " aligned=" . ((count($evs) === count($samples) && count($samples) === $st["event_count"] && $st["alloc_sample_count"] === $st["event_count"] && $st["memory_sample_count"] === $st["event_count"]) ? 1 : 0)
        . " mono=" . ($monotonic ? 1 : 0)
        . " peak=" . ($peakOk ? 1 : 0)
        . " usage=" . ($usageOk ? 1 : 0);
    '
);
echo "case2_rc=$rc2 $out2\n";

// 3. Truncation keeps event_count == memory_sample_count == alloc_sample_count
[$rc3, $out3] = $run(
    ['inspector.enabled=1', 'inspector.mode=always_on', 'inspector.alloc_tracking=1', 'inspector.buffer_capacity=6', 'inspector.socket='],
    '
    function step($n) { $x = str_repeat("t", 16384); return strlen($x) + $n; }
    for ($i = 0; $i < 20; $i++) step($i);
    $st = inspector_status();
    $as = inspector_alloc_stats();
    $samples = inspector_alloc_samples();
    $invDiff = ($as["alloc_bytes"] - $as["freed_bytes"]) - $as["net_memory_bytes"];
    echo "ev=" . $st["event_count"]
        . " mem=" . $st["memory_sample_count"]
        . " alloc=" . $st["alloc_sample_count"]
        . " samples=" . count($samples)
        . " dropped=" . ($st["dropped_count"] > 0 ? 1 : 0)
        . " live_ok=" . ($as["alloc_bytes"] >= 20 * 16384 ? 1 : 0)
        . " inv=" . $invDiff;
    '
);
echo "case3_rc=$rc3 $out3\n";

// 4. USE_ZEND_ALLOC=0 disables allocator tracking cleanly without crashing
[$rc4, $out4] = $run(
    ['inspector.enabled=1', 'inspector.mode=always_on', 'inspector.alloc_tracking=1', 'inspector.socket='],
    '
    function work() { $s = str_repeat("u", 1024 * 1024); return strlen($s); }
    work();
    $st = inspector_status();
    $as = inspector_alloc_stats();
    echo "active=" . ($as["active"] ? 1 : 0)
        . " st_alloc=" . ($st["alloc_tracking"] ? 1 : 0)
        . " st_mem=" . ($st["memory_enabled"] ? 1 : 0)
        . " samples=" . $st["alloc_sample_count"];
    ',
    ['USE_ZEND_ALLOC' => '0']
);
echo "case4_rc=$rc4 $out4\n";

// 5. trigger_mode=on_demand untriggered request does NOT install custom MM handlers
[$rc5, $out5] = $run(
    ['inspector.enabled=1', 'inspector.mode=always_on', 'inspector.alloc_tracking=1', 'inspector.trigger_mode=on_demand', 'inspector.socket='],
    '
    function work() { $s = str_repeat("d", 65536); return strlen($s); }
    work();
    $st = inspector_status();
    $as = inspector_alloc_stats();
    echo "rec=" . ($st["recording"] ? 1 : 0)
        . " active=" . ($as["active"] ? 1 : 0)
        . " st_alloc=" . ($st["alloc_tracking"] ? 1 : 0)
        . " bytes=" . $as["alloc_bytes"];
    '
);
echo "case5_rc=$rc5 $out5\n";

// 6. memory_limit OOM (zend_bailout) exits cleanly with PHP fatal (no crash/segfault)
[$rc6, $out6, $err6] = $run(
    ['inspector.enabled=1', 'inspector.mode=always_on', 'inspector.alloc_tracking=1', 'memory_limit=16M', 'display_errors=1', 'inspector.socket='],
    '$x = str_repeat("M", 32 * 1024 * 1024);'
);
$combined6 = $out6 . "\n" . $err6;
echo "case6_oom_clean=" . (($rc6 === 255 && str_contains($combined6, 'Allowed memory size')) ? 1 : 0) . "\n";

// 7. observer_only mode with alloc_tracking=1 tracks request-level allocations without crashing
[$rc7, $out7] = $run(
    ['inspector.enabled=1', 'inspector.mode=observer_only', 'inspector.alloc_tracking=1', 'inspector.socket='],
    '
    $s = str_repeat("O", 512 * 1024);
    $as = inspector_alloc_stats();
    $st = inspector_status();
    $invDiff = ($as["alloc_bytes"] - $as["freed_bytes"]) - $as["net_memory_bytes"];
    echo "active=" . ($as["active"] ? 1 : 0)
        . " bytes_ok=" . ($as["alloc_bytes"] >= 512 * 1024 ? 1 : 0)
        . " ev=" . $st["event_count"]
        . " inv=" . $invDiff;
    '
);
echo "case7_rc=$rc7 $out7\n";
// 8. Reclaim pages both on explicit GC and on automatic allocation pressure.
// Assert progress, not a fixed number of bytes (size classes differ across builds).
foreach ([0, 1] as $explicit) {
    [$rc, $out] = $run(
        ['inspector.enabled=1', 'inspector.mode=always_on', 'inspector.alloc_tracking=1',
         'inspector.socket=', 'memory_limit=12M'],
        '
        $a = [];
        for ($i = 0; $i < 15000; $i++) $a[] = str_repeat("x", 400 + ($i % 7));
        unset($a);
        if (' . $explicit . ' && gc_mem_caches() === 0) exit(2);
        $s = inspector_alloc_stats();
        $b = str_repeat("Z", 6 * 1024 * 1024);
        $e = inspector_alloc_stats();
        echo (int)($e["active"] && $e["alloc_bytes"] - $s["alloc_bytes"] >= strlen($b)
            && $e["alloc_bytes"] - $e["freed_bytes"] === $e["net_memory_bytes"]);
        '
    );
    echo "case8_gc=$explicit rc=$rc ok=$out\n";
}
?>
--EXPECT--
case1_rc=0 off_active=0 status_alloc=0 mem=0 samples=0 ev_keys=8 has_mem_key=0
case2_rc=0 active=1 st_alloc=1 st_mem=1 churn_ok=1 realloc_ok=1 post_gc_ok=1 inv=0 aligned=1 mono=1 peak=1 usage=1
case3_rc=0 ev=6 mem=6 alloc=6 samples=6 dropped=1 live_ok=1 inv=0
case4_rc=0 active=0 st_alloc=0 st_mem=0 samples=0
case5_rc=0 rec=0 active=0 st_alloc=0 bytes=0
case6_oom_clean=1
case7_rc=0 active=1 bytes_ok=1 ev=1 inv=0
case8_gc=0 rc=0 ok=1
case8_gc=1 rc=0 ok=1
