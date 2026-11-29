<?php
// The checked URL is fetched with a handle created and configured here, without redirects.
function proxy_image() {
    $url = $_GET['url'];
    $host = parse_url($url, PHP_URL_HOST);
    $ip = gethostbyname($host);
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        http_response_code(403);
        exit;
    }
    $ch = curl_init();
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);
    curl_setopt($ch, CURLOPT_URL, $url);
    $data = curl_exec($ch);
    curl_close($ch);
    header('Content-Type: image/png');
    echo $data;
}
proxy_image();
