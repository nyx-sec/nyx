<?php
// mt_rand() builds the form token kept in the session.
function issueFormValue(): string
{
    $value = '';
    for ($i = 0; $i < 32; $i++) {
        $value .= dechex(mt_rand(0, 15));
    }
    $_SESSION['form_token'] = $value;
    return $value;
}
