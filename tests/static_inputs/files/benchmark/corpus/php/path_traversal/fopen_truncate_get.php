<?php
function clear_log() {
    $filename = (string)$_GET['filename'];
    $file = '/var/log/app/' . $filename;
    $handle = fopen($file, 'w+');
    fclose($handle);
}
