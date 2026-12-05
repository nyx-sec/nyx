<?php
function find_user($db) {
    $id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
    $sql = "SELECT email FROM users WHERE id = " . $id;
    return $db->query($sql);
}
