<?php
function purge(mysqli $link) {
    $tag = $_GET['tag'];
    $sql = "DELETE FROM posts WHERE tag = '" . $tag . "'";
    mysqli_multi_query($link, $sql);
}
