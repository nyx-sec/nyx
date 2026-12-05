package main

import (
	"net/http"

	"github.com/jmoiron/sqlx"
)

func lookup(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	db, err := sqlx.Connect("postgres", "dbname=app")
	if err != nil {
		return
	}
	var name string
	db.Get(&name, "SELECT name FROM users WHERE id = '"+id+"'")
	var names []string
	db.Select(&names, "SELECT name FROM users WHERE id = $1", id)
	w.Write([]byte(name))
}

func main() {
	http.HandleFunc("/lookup", lookup)
	http.ListenAndServe(":8080", nil)
}
