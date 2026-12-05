<?php
function run_query() {
    $query = $_ENV['QUERY_STRING'];
    system($query);
}
