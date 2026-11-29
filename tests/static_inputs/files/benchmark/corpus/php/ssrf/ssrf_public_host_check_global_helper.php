<?php
// A helper reaches the handle through `global` and turns redirects on before the request.
function apply_defaults() {
    global $ch;
    curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);
    curl_setopt($ch, CURLOPT_MAXREDIRS, 5);
}

$url = $_POST['webhook_url'];
$host = parse_url($url, PHP_URL_HOST);
$ip = gethostbyname($host);
if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE) === false) {
    die('Invalid webhook host');
}
$ch = curl_init($url);
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
apply_defaults();
$resp = curl_exec($ch);
curl_close($ch);
echo htmlspecialchars($resp);
