<?php
// The user part of http://8.8.8.8@127.0.0.1/ is checked, the request goes to the host.
$feed = $_POST['feed'];
$user = parse_url($feed, PHP_URL_USER);
$addr = gethostbyname($user);
if (!filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE)) {
    die('blocked');
}
$xml = file_get_contents($feed);
echo htmlspecialchars($xml);
