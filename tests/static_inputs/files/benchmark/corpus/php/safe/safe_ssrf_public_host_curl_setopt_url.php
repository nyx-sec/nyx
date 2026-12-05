<?php
// The webhook host must resolve to a global address; curl does not follow redirects.
$url = $_POST['webhook_url'];
$host = parse_url($url, PHP_URL_HOST);
$ip = gethostbyname($host);
if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE)) {
    die('Invalid webhook host');
}
$ch = curl_init();
curl_setopt($ch, CURLOPT_URL, $url);
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
curl_setopt($ch, CURLOPT_FOLLOWLOCATION, 0);
$resp = curl_exec($ch);
curl_close($ch);
echo htmlspecialchars($resp);
