package main

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

type store struct{ db *sql.DB }

func lookup(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	var name string
	db.QueryRow("SELECT name FROM users WHERE id = ?", id).Scan(&name)
	db.QueryRowContext(r.Context(), "SELECT name FROM users WHERE id = ?", id).Scan(&name)
	w.Write([]byte(name))
}

func (s *store) lookup(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	var name string
	s.db.QueryRow("SELECT name FROM users WHERE id = ?", id).Scan(&name)
	w.Write([]byte(name))
}

func lookupNamed(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	var name string
	q := "SELECT name FROM users WHERE id = ?"
	db.QueryRow(q, id).Scan(&name)
	w.Write([]byte(name))
}

func main() {
	http.HandleFunc("/lookup", lookup)
	http.HandleFunc("/store", (&store{db: db}).lookup)
	http.HandleFunc("/named", lookupNamed)
	http.ListenAndServe(":8080", nil)
}
