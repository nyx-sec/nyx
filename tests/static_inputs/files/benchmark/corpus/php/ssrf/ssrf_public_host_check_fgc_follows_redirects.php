<?php
// The host is checked once, but file_get_contents follows redirects by default.
$feed = $_POST['feed'];
$host = parse_url($feed, PHP_URL_HOST);
$addr = gethostbyname($host);
if (!filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE)) {
    die('blocked');
}
$xml = file_get_contents($feed);
echo htmlspecialchars($xml);
