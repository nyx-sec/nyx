<?php
$file = $_GET['f'];
$path = $_ENV['UPLOAD_DIR'] . '/' . $file;
readfile($path);

$host = $_GET['host'];
$cmd = $_ENV['PING_BIN'] . ' -c 1 ' . $host;
system($cmd);

$index = $_ENV['UPLOAD_DIR'] . '/index.html';
readfile($index);
