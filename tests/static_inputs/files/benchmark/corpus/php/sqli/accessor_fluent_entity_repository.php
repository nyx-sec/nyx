<?php
class Ticket {
    private $title;
    private $notes;
    public function setTitle($title) { $this->title = $title; return $this; }
    public function getTitle() { return $this->title; }
    public function setNotes($notes) { $this->notes = $notes; return $this; }
    public function getNotes() { return $this->notes; }
}

class TicketRepository {
    private $db;
    public function create(Ticket $ticket) {
        $sql = sprintf("INSERT INTO tickets (title, notes) VALUES ('%s', '%s')",
            $this->db->escape_string($ticket->getTitle()), $ticket->getNotes());
        $this->db->query($sql);
    }
}

function add_ticket(TicketRepository $repo) {
    $ticket = new Ticket();
    $ticket->setTitle($_POST['title'])->setNotes($_POST['notes']);
    $repo->create($ticket);
}
