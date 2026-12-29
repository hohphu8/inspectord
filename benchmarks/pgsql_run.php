<?php
declare(strict_types=1);

/**
 * CK29.1 Real-Database PostgreSQL (ext/pgsql) Instrumentation Verification Harness.
 *
 * Spins up an isolated ephemeral PostgreSQL cluster in /tmp via initdb + pg_ctl
 * (or connects to an existing server via INSPECTOR_PGSQL_DSN), launches inspectord,
 * runs PHP scripts with inspector.so + pgsql in both always_on and deep modes, and
 * verifies PHP API, .itrace v9, daemon HTTP API, Compare, OTLP, Chrome Trace, and CLI.
 */

$root = realpath(__DIR__ . '/..');
$extPath = $root . '/ext/modules/inspector.so';
$daemonBin = getenv('INSPECTOR_DAEMON_BIN') ?: ($root . '/build/daemon/inspectord');
$cliBin = $root . '/build/cli/inspector-dump';

foreach ([$extPath, $daemonBin, $cliBin] as $reqFile) {
    if (!file_exists($reqFile)) {
        fwrite(STDERR, "Missing build artifact: {$reqFile}. Run `make all` first.\n");
        exit(1);
    }
}

$extDir = (string)ini_get('extension_dir');
$hasPgsqlExt = extension_loaded('pgsql') || file_exists($extDir . '/pgsql.so');
if (!$hasPgsqlExt) {
    fwrite(STDERR, "PHP pgsql extension is not installed for " . PHP_BINARY . " (looked in {$extDir}).\n");
    exit(1);
}

function findPgBinary(string $name): ?string {
    $dirs = array_filter(explode(':', (string)getenv('PATH')));
    $pgDirs = glob('/usr/lib/postgresql/*/bin') ?: [];
    rsort($pgDirs, SORT_NATURAL);
    $dirs = array_values(array_unique(array_merge($dirs, $pgDirs, ['/usr/local/bin', '/usr/bin'])));
    foreach ($dirs as $dir) {
        $full = rtrim($dir, '/') . '/' . $name;
        if (is_executable($full)) {
            return $full;
        }
    }
    return null;
}

function getFreePort(): int {
    $sock = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
    if (!$sock) {
        throw new RuntimeException("Failed to allocate port: {$errstr}");
    }
    $name = stream_socket_get_name($sock, false);
    fclose($sock);
    $parts = explode(':', $name);
    return (int)end($parts);
}

function httpGetJson(string $url): array {
    $ctx = stream_context_create(['http' => ['timeout' => 5, 'ignore_errors' => true]]);
    $body = @file_get_contents($url, false, $ctx);
    if ($body === false) {
        throw new RuntimeException("HTTP GET failed: {$url}");
    }
    $decoded = json_decode($body, true);
    if (!is_array($decoded)) {
        throw new RuntimeException("Invalid JSON from {$url}: " . substr($body, 0, 200));
    }
    return $decoded;
}

function waitForDaemon(string $baseUrl, int $expectedTraces): void {
    for ($i = 0; $i < 200; $i++) {
        try {
            $h = httpGetJson($baseUrl . '/api/health');
            if (($h['status'] ?? '') === 'ok' && (int)($h['traces'] ?? 0) >= $expectedTraces) {
                return;
            }
        } catch (Throwable $e) {
        }
        usleep(25000);
    }
    throw new RuntimeException("Timed out waiting for daemon at {$baseUrl} (expected >= {$expectedTraces} traces)");
}

function rmTree(string $dir): void {
    if (!is_dir($dir)) {
        return;
    }
    $items = scandir($dir);
    if (!is_array($items)) {
        return;
    }
    foreach ($items as $item) {
        if ($item === '.' || $item === '..') {
            continue;
        }
        $p = $dir . '/' . $item;
        if (is_link($p) || is_file($p)) {
            @unlink($p);
        } elseif (is_dir($p)) {
            rmTree($p);
        }
    }
    @rmdir($dir);
}

function stopProc($proc, array $pipes = []): void {
    foreach ($pipes as $p) {
        if (is_resource($p)) {
            @fclose($p);
        }
    }
    if (!is_resource($proc)) {
        return;
    }
    $st = proc_get_status($proc);
    if ($st['running']) {
        @proc_terminate($proc, 15);
        for ($i = 0; $i < 60; $i++) {
            $st = proc_get_status($proc);
            if (!$st['running']) {
                break;
            }
            usleep(50000);
        }
        if ($st['running']) {
            @proc_terminate($proc, 9);
        }
    }
    @proc_close($proc);
}

function assertEq($actual, $expected, string $label): void {
    if ($actual !== $expected) {
        throw new RuntimeException(
            "ASSERT FAIL [{$label}]: expected=" . json_encode($expected) . " actual=" . json_encode($actual)
        );
    }
}

function assertTrue(bool $cond, string $label): void {
    if (!$cond) {
        throw new RuntimeException("ASSERT FAIL [{$label}]");
    }
}

$tmpDir = sys_get_temp_dir() . '/inspector_pgsql_test_' . bin2hex(random_bytes(8));
if (!mkdir($tmpDir, 0700)) {
    throw new RuntimeException('Could not create isolated temp directory');
}

$pgDataDir = null;
$pgCtlBin = null;
$daemonProc = null;
$daemonPipes = [];

try {
    $pgDsn = getenv('INSPECTOR_PGSQL_DSN') ?: '';
    if ($pgDsn === '') {
        $initdbBin = findPgBinary('initdb');
        $pgCtlBin = findPgBinary('pg_ctl');
        if ($initdbBin === null || $pgCtlBin === null) {
            fwrite(
                STDERR,
                "PostgreSQL server binaries (initdb / pg_ctl) not found.\n" .
                "Install postgresql or set INSPECTOR_PGSQL_DSN to a running database.\n"
            );
            exit(1);
        }
        $pgDataDir = $tmpDir . '/pgdata';
        $pgSockDir = $tmpDir . '/pgsock';
        $pgLog = $tmpDir . '/pg.log';
        @mkdir($pgSockDir, 0700, true);
        $pgPort = getFreePort();

        echo "Initializing ephemeral PostgreSQL cluster in {$pgDataDir}...\n";
        $initOut = [];
        $initRc = 0;
        exec(
            sprintf(
                '%s -D %s --no-sync --auth=trust --encoding=UTF8 --locale=C 2>&1',
                escapeshellarg($initdbBin),
                escapeshellarg($pgDataDir)
            ),
            $initOut,
            $initRc
        );
        if ($initRc !== 0) {
            throw new RuntimeException("initdb failed:\n" . implode("\n", $initOut));
        }

        $startOut = [];
        $startRc = 0;
        $opts = sprintf('-k %s -p %d -h "" -c listen_addresses=""', $pgSockDir, $pgPort);
        exec(
            sprintf(
                '%s -D %s -l %s -o %s -w start 2>&1',
                escapeshellarg($pgCtlBin),
                escapeshellarg($pgDataDir),
                escapeshellarg($pgLog),
                escapeshellarg($opts)
            ),
            $startOut,
            $startRc
        );
        if ($startRc !== 0) {
            $log = file_exists($pgLog) ? file_get_contents($pgLog) : '';
            throw new RuntimeException("pg_ctl start failed:\n" . implode("\n", $startOut) . "\n{$log}");
        }
        $pgDsn = sprintf('host=%s port=%d dbname=postgres', $pgSockDir, $pgPort);
        echo "Ephemeral PostgreSQL ready ({$pgDsn})\n";
    }

    // Use inline rows in all scenarios. The optional external DSN must never
    // cause fixture setup, cleanup or name resolution against application tables.
    putenv('CK291_TEST_DSN=' . $pgDsn);

    // Start inspectord.
    $httpPort = getFreePort();
    $baseUrl = "http://127.0.0.1:{$httpPort}";
    $daemonSock = $tmpDir . '/inspectord.sock';
    $daemonDb = $tmpDir . '/inspectord.db';
    $daemonProc = proc_open(
        [$daemonBin, '--socket', $daemonSock, '--db', $daemonDb, '--http', "127.0.0.1:{$httpPort}", '--ui-dir', $root . '/ui'],
        [0 => ['pipe', 'r'], 1 => ['file', $tmpDir . '/daemon.log', 'w'], 2 => ['file', $tmpDir . '/daemon.log', 'a']],
        $daemonPipes
    );
    if (!is_resource($daemonProc)) {
        throw new RuntimeException('Failed to start inspectord');
    }
    fclose($daemonPipes[0]);
    waitForDaemon($baseUrl, 0);

    $traceSeq = 0;
    $runScenario = function (string $name, string $code, string $mode = 'always_on', bool $loadPdoPgsql = false) use (
        $extPath, $extDir, $tmpDir, $daemonSock, $baseUrl, &$traceSeq
    ): array {
        $traceSeq++;
        $caseDir = $tmpDir . '/case_' . $traceSeq . '_' . $name;
        $traceDir = $caseDir . '/traces';
        @mkdir($traceDir, 0777, true);
        $script = $caseDir . '/run.php';

        $preamble = "<?php\ndeclare(strict_types=1);\n\$PG_DSN = getenv('CK291_TEST_DSN');\n";
        file_put_contents($script, $preamble . $code);

        $args = [escapeshellarg(PHP_BINARY), '-n'];
        if (file_exists($extDir . '/pgsql.so')) {
            $args[] = '-d ' . escapeshellarg('extension=' . $extDir . '/pgsql.so');
        }
        if ($loadPdoPgsql) {
            if (file_exists($extDir . '/pdo.so')) {
                $args[] = '-d ' . escapeshellarg('extension=' . $extDir . '/pdo.so');
            }
            if (file_exists($extDir . '/pdo_pgsql.so')) {
                $args[] = '-d ' . escapeshellarg('extension=' . $extDir . '/pdo_pgsql.so');
            }
        }
        $args[] = '-d ' . escapeshellarg('extension=' . $extPath);
        $args[] = '-d display_errors=stderr';
        $args[] = '-d zend.assertions=1';
        $args[] = '-d inspector.enabled=1';
        $args[] = '-d ' . escapeshellarg('inspector.mode=' . $mode);
        $args[] = '-d ' . escapeshellarg('inspector.trace_dir=' . $traceDir);
        $args[] = '-d ' . escapeshellarg('inspector.socket=' . $daemonSock);
        $args[] = '-d inspector.socket_timeout_ms=500';
        $args[] = escapeshellarg($script);

        $out = [];
        $rc = 0;
        $stderr = $caseDir . '/child.log';
        exec(implode(' ', $args) . ' 2>' . escapeshellarg($stderr), $out, $rc);
        if ($rc !== 0) {
            $out[] = (string)file_get_contents($stderr);
            throw new RuntimeException("Scenario {$name} failed (rc={$rc}):\n" . implode("\n", $out));
        }

        waitForDaemon($baseUrl, $traceSeq);
        $files = glob($traceDir . '/trace_*.itrace');
        assertTrue(!empty($files), "{$name}: .itrace file written");
        $detail = httpGetJson("{$baseUrl}/api/traces/{$traceSeq}");
        $stdout = implode("\n", $out);
        $phpJson = json_decode($stdout, true, 512, JSON_THROW_ON_ERROR);
        return ['id' => $traceSeq, 'file' => $files[0], 'detail' => $detail, 'php' => $phpJson, 'stdout' => $stdout];
    };

    $vendorDir = $tmpDir . '/vendor/pgwrap';
    @mkdir($vendorDir, 0777, true);
    file_put_contents($vendorDir . '/Repo.php', <<<'PHP'
<?php
namespace Vendor\PgWrap;
class Repo {
    public function __construct(private \PgSql\Connection $conn) {}
    public function findComment(int $postId): array {
        $r = pg_query_params($this->conn, 'SELECT id, body FROM (SELECT id, id AS post_id, id::text AS body FROM pg_catalog.generate_series(1,5) AS t(id)) AS comments WHERE post_id = $1', [$postId]);
        return pg_fetch_all($r) ?: [];
    }
    public function findCommentsIn(array $ids): array {
        $ph = implode(',', array_map(fn($i) => '$' . ($i + 1), array_keys($ids)));
        $r = pg_query_params($this->conn, "SELECT id, body FROM (SELECT id, id AS post_id, id::text AS body FROM pg_catalog.generate_series(1,5) AS t(id)) AS comments WHERE post_id IN ({$ph})", $ids);
        return pg_fetch_all($r) ?: [];
    }
}
PHP);

    foreach (['always_on', 'deep'] as $mode) {
        // 1. Explicit + default connection, sync ops, params privacy, dollar-quote fingerprinting, errors
        $c1 = $runScenario("sync_and_privacy_{$mode}", <<<'PHP'
$c = pg_connect($PG_DSN);
assert($c instanceof PgSql\Connection);
pg_query($c, 'SELECT id, name FROM (SELECT id, id::text AS name FROM pg_catalog.generate_series(1,3) AS t(id)) AS users WHERE id = 1');
pg_query('SELECT id FROM (SELECT id, id::text AS name FROM pg_catalog.generate_series(1,3) AS t(id)) AS users WHERE id = 2'); // default connection overload
pg_query_params($c, 'SELECT name FROM (SELECT id, id::text AS name FROM pg_catalog.generate_series(1,3) AS t(id)) AS users WHERE id = $1 AND name <> $2', [1, 'PG_SECRET_BIND_VAL']);
pg_query_params('SELECT $1::int AS n, $$secret literal$$ AS s', [42]);
pg_prepare($c, 'u_by_id', 'SELECT name FROM (SELECT id, id::text AS name FROM pg_catalog.generate_series(1,3) AS t(id)) AS users WHERE id = $1');
pg_execute($c, 'u_by_id', [2]);
@pg_prepare($c, 'bad_prep', 'SELECT * FROM pg_temp.no_such_pg_prep_tbl');
@pg_query($c, 'SELECT * FROM pg_temp.no_such_pg_query_tbl');
pg_close($c);
echo json_encode(inspector_queries());
PHP, $mode);

        $q1 = $c1['detail']['queries'];
        assertEq(array_column($c1['php'], 'sql'), array_column($q1, 'sql'), "{$mode}: PHP vs daemon SQL");
        assertEq(array_column($q1, 'error'), [false, false, false, false, false, true, true], "{$mode}: sync errors");
        assertEq(count($q1), 7, "{$mode}: sync_and_privacy records 7 queries (ok prepare does not double-count)");
        assertEq(array_column($q1, 'driver'), array_fill(0, 7, 'pgsql'), "{$mode}: all driver=pgsql");
        assertEq(
            array_column($q1, 'op'),
            ['query', 'query', 'query_params', 'query_params', 'execute', 'prepare', 'query'],
            "{$mode}: sync ops"
        );
        assertEq($q1[3]['fingerprint'], 'SELECT ?::int AS n, ? AS s', "{$mode}: dollar-quote & cast fingerprint");
        assertEq($q1[4]['sql'], 'SELECT name FROM (SELECT id, id::text AS name FROM pg_catalog.generate_series(1,3) AS t(id)) AS users WHERE id = $1', "{$mode}: pg_execute resolves prepared SQL");
        assertEq($q1[5]['error'], true, "{$mode}: failed pg_prepare error=true");
        assertEq($q1[6]['error'], true, "{$mode}: failed pg_query error=true");
        assertTrue(!str_contains(json_encode($c1['detail']), 'PG_SECRET_BIND_VAL'), "{$mode}: bound params never leaked");

        // 2. Parallel async pg_send_* + pg_get_result, multi-statement late error, wall < sum, concurrency >= 2
        $c2 = $runScenario("async_parallel_{$mode}", <<<'PHP'
$c1 = pg_connect($PG_DSN, PGSQL_CONNECT_FORCE_NEW);
$c2 = pg_connect($PG_DSN, PGSQL_CONNECT_FORCE_NEW);

assert(pg_send_query($c1, 'SELECT pg_sleep(0.06) AS a') !== false);
assert(pg_send_query_params($c2, 'SELECT pg_sleep($1) AS b', [0.06]) !== false);
while ($r = pg_get_result($c1)) {}
while ($r = pg_get_result($c2)) {}

// Async prepare + async execute
assert(pg_send_prepare($c1, 'async_st', 'SELECT name FROM (SELECT id, id::text AS name FROM pg_catalog.generate_series(1,3) AS t(id)) AS users WHERE id = $1') !== false);
while ($r = pg_get_result($c1)) {}
assert(pg_send_execute($c1, 'async_st', [1]) !== false);
while ($r = pg_get_result($c1)) {}

// Multi-statement late error on 2nd pg_get_result()
assert(pg_send_query($c1, 'SELECT 1; SELECT * FROM pg_temp.missing_pg_multi_tbl') !== false);
$r1 = pg_get_result($c1);
assert($r1 !== false);
$r2 = pg_get_result($c1);
assert($r2 !== false);
while (pg_get_result($c1)) {}

// Unreaped async query finalized on pg_close()
assert(pg_send_query($c2, 'SELECT 991 AS unreaped_close') !== false);
pg_close($c2);
pg_close($c1);
echo json_encode(inspector_queries());
PHP, $mode);

        $an2 = $c2['detail']['analysis'];
        assertEq(count($c2['php']), 5, "{$mode}: async queries visible through PHP");
        assertEq(array_column($c2['detail']['queries'], 'error'), [false, false, false, true, false], "{$mode}: async errors");
        $q2 = $c2['detail']['queries'];
        assertEq(count($q2), 5, "{$mode}: async_parallel 5 queries (ok async_prepare does not double-count)");
        assertEq($an2['async_queries'], 5, "{$mode}: analysis.async_queries=5");
        assertTrue($an2['query_max_concurrency'] >= 2, "{$mode}: query_max_concurrency >= 2");
        assertTrue($an2['query_wall_ns'] < $an2['total_query_ns'], "{$mode}: query_wall_ns < total_query_ns");
        assertEq($q2[2]['op'], 'async_execute', "{$mode}: async_execute op");
        assertEq($q2[2]['sql'], 'SELECT name FROM (SELECT id, id::text AS name FROM pg_catalog.generate_series(1,3) AS t(id)) AS users WHERE id = $1', "{$mode}: async_execute resolved SQL");
        assertEq($q2[3]['error'], true, "{$mode}: multi-statement late error marked");
        assertEq($q2[4]['sql'], 'SELECT 991 AS unreaped_close', "{$mode}: unreaped close recorded");

        // 3. Regressions B, C, D, E: cancel/reset/sync-interleave, bad pg_get_result arg count, DEALLOCATE, 8192 cap
        $c3 = $runScenario("regressions_bcde_{$mode}", <<<'PHP'
$c = pg_connect($PG_DSN, PGSQL_CONNECT_FORCE_NEW);

// B: cancel + reset + sync interleave before failing async query B must attribute error to B, not A
assert(pg_send_query($c, 'SELECT 11 AS query_a_canceled') !== false);
assert(pg_cancel_query($c) === true);
assert(pg_send_query($c, 'SELECT * FROM pg_temp.missing_after_cancel_b') !== false);
while (pg_get_result($c)) {}

assert(pg_send_query($c, 'SELECT 22 AS query_a_sync_drain') !== false);
pg_query($c, 'SELECT 23 AS sync_interleave');
assert(pg_send_query($c, 'SELECT * FROM pg_temp.missing_after_sync_b') !== false);
while (pg_get_result($c)) {}

// C: wrong arg count on pg_get_result must NOT poison pending query
assert(pg_send_query($c, 'SELECT 55 AS after_arg_err') !== false);
try {
    /** @noinspection PhpTooManyParametersInspection */
    pg_get_result($c, 'extra_arg');
} catch (ArgumentCountError $e) {
}
$res55 = pg_get_result($c);
assert($res55 !== false && pg_result_status($res55) === PGSQL_TUPLES_OK);
while (pg_get_result($c)) {}

// D: DEALLOCATE + raw PREPARE reuse must invalidate stale pg_prepare mapping
assert(pg_prepare($c, 'reuse', 'SELECT 101') !== false);
pg_query($c, 'DEALLOCATE reuse');
pg_query($c, 'PREPARE reuse AS SELECT 102');
$r102 = pg_execute($c, 'reuse', []);
assert(pg_fetch_result($r102, 0, 0) === '102');

// D2: pg_connection_reset clears prepared statement cache
assert(pg_prepare($c, 'after_reset', 'SELECT 201') !== false);
assert(pg_connection_reset($c) === true);
pg_query($c, 'PREPARE after_reset AS SELECT 202');
$r202 = pg_execute($c, 'after_reset', []);
assert(pg_fetch_result($r202, 0, 0) === '202');

// A synchronous server error still consumes the previous async result.
// Verify completion immediately, before another dispatch can hide a stale entry.
assert(pg_send_query($c, 'SELECT 56 AS before_sync_error') !== false);
assert(@pg_query($c, 'SELECT * FROM pg_temp.ck291_missing_middle') === false);
$seen = array_column(inspector_queries(), 'error', 'sql');
assert(($seen['SELECT 56 AS before_sync_error'] ?? null) === false);

// Only apply invalidation for actual commands, including later async results.
assert(pg_prepare($c, 'batched', 'SELECT 401') !== false);
pg_query($c, 'SELECT $$; DEALLOCATE batched;$$');
pg_execute($c, 'batched', []);
assert(pg_send_query($c, 'SELECT 1; DEALLOCATE /* note */ batched; PREPARE batched AS SELECT 402'));
while ($result = pg_get_result($c)) {
    assert(pg_result_status($result) !== PGSQL_FATAL_ERROR);
}
assert(pg_fetch_result(pg_execute($c, 'batched', []), 0, 0) === '402');

// E: oversized prepared SQL is capped at 8192 bytes in extension cache
$bigSql = 'SELECT 301 /* ' . str_repeat('X', 32768) . ' */';
assert(pg_prepare($c, 'big_stmt', $bigSql) !== false);
pg_execute($c, 'big_stmt', []);

pg_close($c);
echo json_encode(inspector_queries());
PHP, $mode);

        $bySql3 = [];
        foreach ($c3['detail']['queries'] as $qr) {
            $bySql3[$qr['sql']] = $qr;
        }
        assertEq($bySql3['SELECT 11 AS query_a_canceled']['error'] ?? null, false, "{$mode}: B cancel A error=false");
        assertEq($bySql3['SELECT * FROM pg_temp.missing_after_cancel_b']['error'] ?? null, true, "{$mode}: B cancel B error=true");
        assertEq($bySql3['SELECT 22 AS query_a_sync_drain']['error'] ?? null, false, "{$mode}: B sync A error=false");
        assertEq($bySql3['SELECT * FROM pg_temp.missing_after_sync_b']['error'] ?? null, true, "{$mode}: B sync B error=true");
        assertEq($bySql3['SELECT 55 AS after_arg_err']['error'] ?? null, false, "{$mode}: C argcount error=false");
        assertTrue(isset($bySql3['EXECUTE reuse']), "{$mode}: D DEALLOCATE invalidated stale SELECT 101");
        assertTrue(isset($bySql3['EXECUTE after_reset']), "{$mode}: D pg_connection_reset invalidated stale SELECT 201");
        assertTrue(isset($bySql3['SELECT 401']), "{$mode}: quoted text preserved the prepared mapping");
        assertTrue(isset($bySql3['EXECUTE batched']), "{$mode}: async batch invalidated the prepared mapping");
        $foundBig = false;
        foreach ($c3['detail']['queries'] as $qr) {
            if (str_starts_with($qr['sql'], 'SELECT 301 /*')) {
                assertTrue(strlen($qr['sql']) <= 8192, "{$mode}: E oversized SQL capped <= 8192");
                $foundBig = true;
            }
        }
        assertTrue($foundBig, "{$mode}: E big_stmt executed and recorded");

        // 4. N+1 skipping /vendor/ + Eager Compare + OTLP + CLI
        $cN1 = $runScenario("n1_{$mode}", "require " . var_export($vendorDir . '/Repo.php', true) . ";\n" . <<<'PHP'
function loadPgPostsN1(PgSql\Connection $conn): int {
    $repo = new \Vendor\PgWrap\Repo($conn);
    $posts = pg_fetch_all(pg_query($conn, 'SELECT id FROM pg_catalog.generate_series(1,5) AS posts(id) ORDER BY id')) ?: [];
    $cnt = 0;
    foreach ($posts as $p) {
        $cnt += count($repo->findComment((int)$p['id']));
    }
    return $cnt;
}
$c = pg_connect($PG_DSN);
echo json_encode(['total' => loadPgPostsN1($c)]);
pg_close($c);
PHP, $mode);

        $cOpt = $runScenario("opt_{$mode}", "require " . var_export($vendorDir . '/Repo.php', true) . ";\n" . <<<'PHP'
function loadPgPostsOpt(PgSql\Connection $conn): int {
    $repo = new \Vendor\PgWrap\Repo($conn);
    $posts = pg_fetch_all(pg_query($conn, 'SELECT id FROM pg_catalog.generate_series(1,5) AS posts(id) ORDER BY id')) ?: [];
    $ids = array_map(fn($p) => (int)$p['id'], $posts);
    return count($repo->findCommentsIn($ids));
}
$c = pg_connect($PG_DSN);
echo json_encode(['total' => loadPgPostsOpt($c)]);
pg_close($c);
PHP, $mode);

        assertEq($cN1['php']['total'], 5, "{$mode}: N+1 returns all fixture rows");
        assertEq($cOpt['php']['total'], 5, "{$mode}: eager query returns all fixture rows");
        assertEq($cN1['detail']['analysis']['n_plus_one_groups'], 1, "{$mode}: PgSQL N+1 detected");
        $n1Grp = null;
        foreach ($cN1['detail']['query_groups'] as $g) {
            if (!empty($g['is_n_plus_one'])) {
                $n1Grp = $g;
                break;
            }
        }
        assertTrue($n1Grp !== null && $n1Grp['driver'] === 'pgsql', "{$mode}: N+1 group driver=pgsql");
        assertEq($n1Grp['origin_func'], 'loadPgPostsN1', "{$mode}: N+1 origin skips /vendor/");

        $cmp = httpGetJson("{$baseUrl}/api/compare?base={$cN1['id']}&target={$cOpt['id']}");
        assertEq($cmp['counts']['fixed_n_plus_one'], 1, "{$mode}: Compare fixed_n_plus_one=1");
        assertEq($cmp['deltas']['total_queries'], -4, "{$mode}: Compare delta_total_queries=-4");

        $otlp = httpGetJson("{$baseUrl}/api/traces/{$c2['id']}/otlp");
        $otlpJson = json_encode($otlp);
        assertTrue(str_contains($otlpJson, '"postgresql"'), "{$mode}: OTLP db.system=postgresql");
        assertTrue(str_contains($otlpJson, '"inspector.db.async"'), "{$mode}: OTLP inspector.db.async=true");

        $cliOut = [];
        $cliChrome = $tmpDir . "/chrome_pg_{$mode}.json";
        exec(
            sprintf(
                '%s %s --summary --queries --chrome-trace %s 2>&1',
                escapeshellarg($cliBin),
                escapeshellarg($c2['file']),
                escapeshellarg($cliChrome)
            ),
            $cliOut,
            $cliRc
        );
        assertEq($cliRc, 0, "{$mode}: CLI dump rc=0");
        $cliTxt = implode("\n", $cliOut);
        assertTrue(str_contains($cliTxt, 'pgsql'), "{$mode}: CLI includes pgsql");
        assertTrue(str_contains($cliTxt, '[ASYNC]'), "{$mode}: CLI includes [ASYNC]");
        $ct = json_decode((string)file_get_contents($cliChrome), true);
        $sqlEvs = array_values(array_filter($ct['traceEvents'] ?? [], fn($e) => ($e['cat'] ?? '') === 'sql'));
        assertEq(count($sqlEvs), 5, "{$mode}: Chrome trace has 5 SQL spans");
        assertEq($sqlEvs[0]['args']['driver'] ?? null, 'pgsql', "{$mode}: Chrome trace driver=pgsql");
        assertEq($sqlEvs[0]['args']['async'] ?? null, true, "{$mode}: Chrome trace async=true");

        echo "PASS [{$mode}] All PostgreSQL sync, async parallel, regressions B-E, N+1, Compare, OTLP & CLI checks!\n";
    }

    echo "PASS: All CK29.1 real-PostgreSQL instrumentation assertions verified!\n";
} finally {
    stopProc($daemonProc, $daemonPipes);
    if ($pgDataDir !== null && $pgCtlBin !== null) {
        exec(
            sprintf('%s -D %s -m immediate stop 2>&1', escapeshellarg($pgCtlBin), escapeshellarg($pgDataDir)),
            $stopOut,
            $stopRc
        );
    }
    rmTree($tmpDir);
}
