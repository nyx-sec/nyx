<?php
// The private-range check alone lets 127.0.0.1 and other reserved addresses through.
$url = $_GET['url'];
if (!preg_match('#^https://#i', $url)) {
    http_response_code(400);
    exit;
}
$host = parse_url($url, PHP_URL_HOST);
$ip = gethostbyname($host);
if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE) === false) {
    http_response_code(400);
    exit;
}
$ch = curl_init($url);
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);
$body = curl_exec($ch);
curl_close($ch);
echo htmlspecialchars($body);
