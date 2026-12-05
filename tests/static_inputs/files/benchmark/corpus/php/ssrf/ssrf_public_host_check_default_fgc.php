<?php
// A default joins the checked URL, then file_get_contents follows redirects.
$url = $_GET['avatar'];
$host = parse_url($url, PHP_URL_HOST);
$ip = gethostbyname($host);
if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
    die('blocked');
}
if (!preg_match('/\.(png|jpe?g|gif)$/i', $url)) {
    $url = 'https://www.example.com/static/default-avatar.png';
}
$img = file_get_contents($url);
file_put_contents('/var/www/cache/avatar.png', $img);
