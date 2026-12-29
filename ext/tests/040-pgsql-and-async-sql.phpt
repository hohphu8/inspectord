--TEST--
CK29.1: inspector loads cleanly without ext/pgsql and exposes async field on SQL queries
--EXTENSIONS--
inspector
--SKIPIF--
<?php
$extDir = PHP_EXTENSION_DIR;
if (!file_exists($extDir . '/pdo.so') || !file_exists($extDir . '/pdo_sqlite.so')) {
    echo 'skip pdo_sqlite extension not available in ' . $extDir;
}
?>
--FILE--
<?php
declare(strict_types=1);

$php = PHP_BINARY;
$extDir = PHP_EXTENSION_DIR;
$ext = realpath(__DIR__ . '/../modules/inspector.so');

// 1. Verify inspector.so loads and traces cleanly with neither pgsql nor mysqli loaded.
$codeNoPg = <<<'PHP'
<?php
declare(strict_types=1);
echo "pgsql_loaded=" . (extension_loaded('pgsql') ? 'yes' : 'no') . "\n";
echo "mysqli_loaded=" . (extension_loaded('mysqli') ? 'yes' : 'no') . "\n";
$st = inspector_status();
echo "inspector_active=" . ($st['active'] ? 'yes' : 'no') . "\n";
function ck29_work(): int { return 7 * 6; }
echo "res=" . ck29_work() . "\n";
echo "queries=" . count(inspector_queries()) . "\n";
PHP;

$tmpScript = sys_get_temp_dir() . '/inspector_no_pgsql_' . getmypid() . '.php';
file_put_contents($tmpScript, $codeNoPg);
$cmd = sprintf(
    '%s -n -d extension=%s -d inspector.enabled=1 -d inspector.mode=always_on %s 2>&1',
    escapeshellarg($php),
    escapeshellarg($ext),
    escapeshellarg($tmpScript)
);
exec($cmd, $out, $rc);
@unlink($tmpScript);

echo "rc1=" . $rc . "\n";
echo implode("\n", $out) . "\n";

// 2. Verify inspector_queries() exposes driver + async boolean on sync PDO queries.
$pdoScript = sys_get_temp_dir() . '/inspector_pdo_async_field_' . getmypid() . '.php';
file_put_contents($pdoScript, <<<'PHP'
<?php
declare(strict_types=1);
$pdo = new PDO('sqlite::memory:');
$pdo->query('SELECT 1 AS a')->fetchAll();
$qs = inspector_queries();
echo "pdo_count=" . count($qs) . "\n";
echo "pdo_driver=" . ($qs[0]['driver'] ?? 'missing') . "\n";
echo "pdo_has_async=" . (array_key_exists('async', $qs[0]) ? 'yes' : 'no') . "\n";
echo "pdo_async=" . (($qs[0]['async'] ?? true) ? 'true' : 'false') . "\n";
PHP);

$out2 = [];
$rc2 = 0;
$cmd2 = sprintf(
    '%s -n -d extension=%s -d extension=%s -d extension=%s -d inspector.enabled=1 -d inspector.mode=always_on %s 2>&1',
    escapeshellarg($php),
    escapeshellarg($extDir . '/pdo.so'),
    escapeshellarg($extDir . '/pdo_sqlite.so'),
    escapeshellarg($ext),
    escapeshellarg($pdoScript)
);
exec($cmd2, $out2, $rc2);
@unlink($pdoScript);

echo "rc2=" . $rc2 . "\n";
echo implode("\n", $out2) . "\n";
?>
--INI--
inspector.enabled=1
inspector.mode=always_on
--EXPECT--
rc1=0
pgsql_loaded=no
mysqli_loaded=no
inspector_active=yes
res=42
queries=0
rc2=0
pdo_count=1
pdo_driver=pdo
pdo_has_async=yes
pdo_async=false
