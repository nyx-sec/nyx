<?php
function clear_log() {
    $filename = (string)basename($_GET['filename']);
    $file = '/var/log/app/' . $filename;
    $handle = fopen($file, 'w+');
    fclose($handle);
}
