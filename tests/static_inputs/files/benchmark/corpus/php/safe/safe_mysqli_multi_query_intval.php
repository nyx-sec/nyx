<?php
function purge(mysqli $link) {
    $id = intval($_GET['id']);
    $sql = "DELETE FROM posts WHERE id = " . $id;
    mysqli_multi_query($link, $sql);
}
