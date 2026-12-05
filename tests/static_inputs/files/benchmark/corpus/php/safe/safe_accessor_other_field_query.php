<?php
class Contact {
    private $email;
    private $name = 'anonymous';
    public function setEmail($email) { $this->email = $email; return $this; }
    public function getEmail() { return $this->email; }
    public function getName() { return $this->name; }
}

function save_contact($db) {
    $contact = new Contact();
    $contact->setEmail($_POST['email']);
    $db->query("INSERT INTO contacts (name) VALUES ('" . $contact->getName() . "')");
}
