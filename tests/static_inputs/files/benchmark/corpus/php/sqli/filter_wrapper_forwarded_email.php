<?php
class Input {
    public static function post(string $name, int $filter) {
        $value = filter_input(INPUT_POST, $name, $filter);
        return $value === false ? '' : $value;
    }
}

function find_user($db) {
    $email = Input::post('email', FILTER_VALIDATE_EMAIL);
    return $db->query("SELECT id FROM users WHERE email = '" . $email . "'");
}
