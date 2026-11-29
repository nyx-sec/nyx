<?php
// md5(uniqid(mt_rand())) is the reset link secret, stored and mailed.
require 'db.php';
$email = $_POST['email'];
$stmt = $pdo->prepare('SELECT id FROM users WHERE email = ?');
$stmt->execute([$email]);
$row = $stmt->fetch();
if ($row) {
    $h = md5($email . time() . mt_rand(1000, 9999));
    $upd = $pdo->prepare('UPDATE users SET reset_hash = ?, reset_time = NOW() WHERE id = ?');
    $upd->execute([$h, $row['id']]);
    $link = 'https://example.com/reset.php?id=' . $row['id'] . '&h=' . $h;
    mail($email, 'Account recovery', "Open this link to choose a new login: $link");
}
echo 'If the address exists, a link has been sent.';
