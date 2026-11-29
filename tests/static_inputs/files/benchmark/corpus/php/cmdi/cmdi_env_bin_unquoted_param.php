<?php
function make_thumb($file, $size) {
    $file = escapeshellarg($file);
    $bin = $_ENV['CONVERT_BIN'];
    system($bin . " -resize " . $size . " " . $file . " /tmp/thumb.png");
}
