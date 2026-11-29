<?php
function show() {
    $name = basename($_GET['file']);
    highlight_file('/srv/app/src/' . $name);
}
