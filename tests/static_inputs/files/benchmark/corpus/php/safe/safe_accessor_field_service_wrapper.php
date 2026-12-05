<?php
class Comment {
    private $author;
    public function setAuthor($author) { $this->author = $author; return $this; }
    public function getAuthor() { return $this->author; }
}

class CommentStore {
    private $db;
    public function insert(Comment $comment) {
        $this->db->query("INSERT INTO comments (author) VALUES ('" . $this->db->escape_string($comment->getAuthor()) . "')");
    }
}

class CommentService {
    private $store;
    public function publish(Comment $comment) {
        $this->store->insert($comment);
    }
}

function post_comment(CommentService $service) {
    $comment = new Comment();
    $comment->setAuthor($_POST['author']);
    $service->publish($comment);
}
