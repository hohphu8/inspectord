--TEST--
Worker started after on-demand miss preserves unobserved application headers
--EXTENSIONS--
inspector
--SKIPIF--
<?php
if (!file_exists(PHP_EXTENSION_DIR . '/curl.so')) echo 'skip curl unavailable';
?>
--FILE--
<?php
$code = <<<'CHILD'
$server = stream_socket_server('tcp://127.0.0.1:0');
$url = 'http://' . stream_socket_get_name($server, false) . '/job';
$ch = curl_init($url);
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_PROXY => '',
    CURLOPT_TIMEOUT_MS => 2000,
    CURLOPT_HTTPHEADER => ['X-Job: bootstrap'],
]);
if (inspector_status()['active']) exit(2);
if (!inspector_begin('JOB', '/worker', null, ['X-Inspector-Profile' => 'match'])) exit(3);
$mh = curl_multi_init();
curl_multi_add_handle($mh, $ch);
curl_multi_exec($mh, $running);
$client = stream_socket_accept($server, 2);
if (!$client) exit(4);
stream_set_blocking($client, false);
$request = '';
$deadline = microtime(true) + 3;
while ($running && microtime(true) < $deadline) {
    curl_multi_exec($mh, $running);
    $request .= fread($client, 8192);
    if (str_contains($request, "\r\n\r\n")) break;
    if ($running) curl_multi_select($mh, 0.01);
}
if (!str_contains($request, "\r\n\r\n")) exit(5);
fwrite($client, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
fclose($client);
do {
    curl_multi_exec($mh, $running);
    if ($running) curl_multi_select($mh, 0.01);
} while ($running && microtime(true) < $deadline);
curl_multi_remove_handle($mh, $ch);
inspector_reset();
echo 'preserved=', (int) str_contains($request, "\r\nX-Job: bootstrap\r\n"), "\n";
CHILD;
$args = [PHP_BINARY, '-n', '-d', 'extension=' . PHP_EXTENSION_DIR . '/curl.so',
         '-d', 'extension=' . realpath(__DIR__ . '/../modules/inspector.so'),
         '-d', 'inspector.enabled=1', '-d', 'inspector.worker_mode=0',
         '-d', 'inspector.trigger_mode=on_demand', '-d', 'inspector.trigger_token=match',
         '-d', 'inspector.propagate_traceparent=1', '-d', 'inspector.socket=', '-r', $code];
passthru(implode(' ', array_map('escapeshellarg', $args)), $rc);
echo "rc=$rc\n";
?>
--INI--
inspector.enabled=0
--EXPECT--
preserved=1
rc=0
