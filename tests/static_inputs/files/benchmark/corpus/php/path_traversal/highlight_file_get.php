<?php
function show() {
    $name = $_GET['file'];
    highlight_file('/srv/app/src/' . $name);
}
