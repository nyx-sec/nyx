package main

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func lookup(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	var a, b string
	e1, e2 := db.QueryRow("SELECT a FROM t WHERE id = ?", id).Scan(&a), db.QueryRow("SELECT b FROM t WHERE id = "+id).Scan(&b)
	if e1 != nil || e2 != nil {
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func main() {
	http.HandleFunc("/lookup", lookup)
	http.ListenAndServe(":8080", nil)
}
