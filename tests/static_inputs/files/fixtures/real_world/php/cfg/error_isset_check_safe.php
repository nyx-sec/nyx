<?php
function validate_id($id)
{
    return is_numeric($id) ? null : "bad id";
}

function show_user($db)
{
    $error = validate_id($_GET['id']);
    if (isset($error)) {
        echo "invalid input";
        return;
    }
    $db->query("SELECT * FROM users WHERE id = " . $_GET['id']);
}
