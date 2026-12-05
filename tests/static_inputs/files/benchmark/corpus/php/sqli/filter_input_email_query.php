<?php
function find_user($db) {
    $email = filter_input(INPUT_POST, 'email', FILTER_VALIDATE_EMAIL);
    $sql = "SELECT id FROM users WHERE email = '" . $email . "'";
    return $db->query($sql);
}
