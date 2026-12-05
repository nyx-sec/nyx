package main

import (
	"database/sql"
	"fmt"
	"net/http"
)

var db *sql.DB

type store struct{ db *sql.DB }

func lookup(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	var name string
	db.QueryRow("SELECT name FROM users WHERE id = '"+id+"'", 1).Scan(&name)
	q := fmt.Sprintf("SELECT name FROM users WHERE id = '%s' AND n = ?", id)
	db.QueryRowContext(r.Context(), q, 1).Scan(&name)
	w.Write([]byte(name))
}

func (s *store) lookup(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	var name string
	s.db.QueryRow("SELECT name FROM users WHERE id = "+id, 1).Scan(&name)
	w.Write([]byte(name))
}

func main() {
	http.HandleFunc("/lookup", lookup)
	http.HandleFunc("/store", (&store{db: db}).lookup)
	http.ListenAndServe(":8080", nil)
}
