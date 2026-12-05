<?php
function run_tool() {
    $tool = $_ENV['APP_TOOL'];
    system($tool);
}
