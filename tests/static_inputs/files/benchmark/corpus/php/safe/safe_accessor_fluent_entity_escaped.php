<?php
class Ticket {
    private $title;
    private $priority;
    public function setTitle($title) { $this->title = $title; return $this; }
    public function getTitle() { return $this->title; }
    public function setPriority(int $priority) { $this->priority = $priority; return $this; }
    public function getPriority() { return $this->priority; }
}

class TicketRepository {
    private $db;
    public function create(Ticket $ticket) {
        $sql = sprintf("INSERT INTO tickets (title, priority) VALUES ('%s', '%s')",
            $this->db->escape_string($ticket->getTitle()), $ticket->getPriority());
        $this->db->query($sql);
    }
}

function add_ticket(TicketRepository $repo) {
    $ticket = new Ticket();
    $ticket->setTitle($_POST['title'])->setPriority($_POST['priority']);
    $repo->create($ticket);
}
