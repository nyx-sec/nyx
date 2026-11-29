<?php
// A default joins the checked URL, then curl fetches it without following redirects.
$url = $_GET['avatar'];
$host = parse_url($url, PHP_URL_HOST);
$ip = gethostbyname($host);
if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
    die('blocked');
}
if (!preg_match('/\.(png|jpe?g|gif)$/i', $url)) {
    $url = 'https://www.example.com/static/default-avatar.png';
}
$ch = curl_init($url);
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);
$img = curl_exec($ch);
curl_close($ch);
file_put_contents('/var/www/cache/avatar.png', $img);
