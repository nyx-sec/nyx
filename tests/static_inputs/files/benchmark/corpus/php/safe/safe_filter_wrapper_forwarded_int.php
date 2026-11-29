<?php
class Input {
    public static function post(string $name, int $filter) {
        $value = filter_input(INPUT_POST, $name, $filter);
        return $value === false ? '' : $value;
    }
}

function find_user($db) {
    $id = Input::post('id', FILTER_VALIDATE_INT);
    return $db->query("SELECT email FROM users WHERE id = " . $id);
}
