<?php
function http_fetch($target) {
    $ch = curl_init($target);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    $out = curl_exec($ch);
    curl_close($ch);
    return $out;
}
$url = $_GET['url'];
$host = parse_url($url, PHP_URL_HOST);
$ip = gethostbyname($host);
if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
    exit;
}
// The string requested is built from the checked URL and names another host.
$body = http_fetch($url . '@127.0.0.1:6379/');
echo htmlspecialchars($body);
