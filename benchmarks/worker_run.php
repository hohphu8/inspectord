<?php
declare(strict_types=1);

/**
 * CK29.2 Long-Running Worker Mode 100,000-Job Stress & RSS Leak Verification Harness.
 *
 * Exercises 100,000 sequential jobs in a single PHP worker process with:
 *   - inspector.worker_mode=1, memory_enabled=1, alloc_tracking=1
 *   - Reused PDO SQLite connection & bootstrap prepared statement
 *   - Mix of flushed jobs (conditional tail trigger + periodic forced flushes),
 *     reset jobs, caught exceptions, and allocations
 *   - RSS sampling at warmup (5k), midpoint (50k), and completion (100k)
 *   - Asserts bounded RSS growth (< 8 MiB across 95,000 jobs) and zero stray traces.
 */

$root = realpath(__DIR__ . '/..');
$extPath = $root . '/ext/modules/inspector.so';
$extDir = (string)ini_get('extension_dir');
$jobsTotal = (int)(getenv('INSPECTOR_WORKER_JOBS') ?: 100000);

if (!file_exists($extPath)) {
    fwrite(STDERR, "Missing {$extPath}. Run `make all` first.\n");
    exit(1);
}

$tmpDir = sys_get_temp_dir() . '/inspector_worker_stress_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$traceDir = $tmpDir . '/traces';
mkdir($traceDir, 0700, true);

try {
    $workerScript = $tmpDir . '/worker.php';
    file_put_contents($workerScript, sprintf(<<<'PHP'
<?php
declare(strict_types=1);

function readRssKb(): int {
    $status = @file_get_contents('/proc/self/status');
    if ($status !== false && preg_match('/^VmRSS:\s+(\d+)\s+kB$/m', $status, $m)) {
        return (int)$m[1];
    }
    return 0;
}

$totalJobs = %d;
$pdo = new PDO('sqlite::memory:');
$pdo->exec('CREATE TABLE items (id INT PRIMARY KEY, val TEXT)');
$pdo->exec("INSERT INTO items VALUES (1, 'a'), (2, 'b'), (3, 'c')");
$stmt = $pdo->prepare('SELECT val FROM items WHERE id = ?');

function executeJob(PDOStatement $stmt, int $i): void {
    $stmt->execute([($i %% 3) + 1]);
    $stmt->fetchColumn();
    $buf = str_repeat('x', 512);
    if (($i %% 10000) === 0) {
        try {
            throw new RuntimeException('periodic_error_' . $i);
        } catch (Throwable $e) {
        }
    }
    unset($buf);
}

$t0 = hrtime(true);
$rssWarmup = 0;
$rssMid = 0;
$emitted = 0;
$resets = 0;

for ($i = 1; $i <= $totalJobs; ++$i) {
    $ok = inspector_begin('queue', 'App\\Jobs\\ProcessItem');
    if (!$ok) {
        fwrite(STDERR, "inspector_begin returned false at job {$i}\n");
        exit(2);
    }
    executeJob($stmt, $i);
    if (($i %% 25000) === 12500) {
        try {
            throw new RuntimeException('reset_error_' . $i);
        } catch (Throwable $e) {
        }
        inspector_reset();
        ++$resets;
    } else {
        if (inspector_flush()) {
            ++$emitted;
        }
    }
    if ($i === 5000) {
        $rssWarmup = readRssKb();
    } elseif ($i === (int)($totalJobs / 2)) {
        $rssMid = readRssKb();
    }
}

$elapsedMs = (hrtime(true) - $t0) / 1e6;
$rssEnd = readRssKb();
$st = inspector_status();

echo json_encode([
    'jobs' => $totalJobs,
    'elapsed_ms' => round($elapsedMs, 2),
    'us_per_job' => round(($elapsedMs * 1000.0) / max(1, $totalJobs), 2),
    'emitted' => $emitted,
    'resets' => $resets,
    'rss_warmup_kb' => $rssWarmup,
    'rss_mid_kb' => $rssMid,
    'rss_end_kb' => $rssEnd,
    'rss_delta_kb' => $rssEnd - $rssWarmup,
    'active_after' => $st['active'],
    'request_count' => $st['request_count'],
    'suppressed_count' => $st['suppressed_count'],
], JSON_PRETTY_PRINT) . "\n";
PHP, $jobsTotal));

    $args = [escapeshellarg(PHP_BINARY), '-n'];
    foreach (['pdo.so', 'pdo_sqlite.so'] as $so) {
        if (file_exists($extDir . '/' . $so)) {
            $args[] = '-d ' . escapeshellarg('extension=' . $extDir . '/' . $so);
        }
    }
    $args[] = '-d ' . escapeshellarg('extension=' . $extPath);
    $args[] = '-d inspector.enabled=1';
    $args[] = '-d inspector.worker_mode=1';
    $args[] = '-d inspector.mode=always_on';
    $args[] = '-d inspector.memory_enabled=1';
    $args[] = '-d inspector.alloc_tracking=1';
    $args[] = '-d inspector.trigger_mode=conditional';
    $args[] = '-d inspector.trigger_on_error=1';
    $args[] = '-d ' . escapeshellarg('inspector.trace_dir=' . $traceDir);
    $args[] = '-d inspector.socket=';
    $args[] = escapeshellarg($workerScript);

    $out = [];
    $rc = 0;
    exec(implode(' ', $args) . ' 2>&1', $out, $rc);
    $rawOut = implode("\n", $out);
    if ($rc !== 0) {
        throw new RuntimeException("Worker stress script failed (rc={$rc}):\n{$rawOut}");
    }
    $res = json_decode($rawOut, true, 512, JSON_THROW_ON_ERROR);
    $files = glob($traceDir . '/*.itrace') ?: [];
    $expectedEmitted = (int)floor($jobsTotal / 10000);

    echo "CK29.2 Worker 100k Stress Results:\n{$rawOut}\n";
    echo "Trace files written: " . count($files) . " (expected {$expectedEmitted})\n";

    if ($res['active_after'] !== false) {
        throw new RuntimeException('Worker still active after final flush');
    }
    if ((int)$res['emitted'] !== $expectedEmitted || count($files) !== $expectedEmitted) {
        throw new RuntimeException("Expected {$expectedEmitted} emitted traces, got emitted={$res['emitted']}, files=" . count($files));
    }
    if ($res['rss_warmup_kb'] > 0 && $res['rss_delta_kb'] > 8192) {
        throw new RuntimeException("RSS grew too much across {$jobsTotal} jobs: delta={$res['rss_delta_kb']} KiB");
    }

    echo "PASS: {$jobsTotal} worker jobs completed cleanly (RSS delta={$res['rss_delta_kb']} KiB, {$res['us_per_job']} us/job, zero stray RSHUTDOWN trace)!\n";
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
