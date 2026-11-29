<?php
// The remember-me value is an MD5 of uniqid() set as a cookie.
function rememberUser($db, $uid)
{
    $r = md5(uniqid());
    $db->update('users', ['remember' => $r], ['id' => $uid]);
    setcookie('r', $r, time() + 86400 * 30, '/', '', true, true);
}
