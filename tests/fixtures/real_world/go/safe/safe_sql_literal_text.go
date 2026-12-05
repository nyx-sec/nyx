package main

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func byStatus(w http.ResponseWriter, r *http.Request) {
	var status string
	switch r.URL.Query().Get("type") {
	case "active":
		status = "1"
	default:
		status = "0"
	}
	rows, err := db.Query("SELECT id FROM users WHERE status = " + status)
	if err == nil {
		rows.Close()
	}
}

func byName(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	name = "admin"
	rows, err := db.Query("SELECT id FROM users WHERE name = '" + name + "'")
	if err == nil {
		rows.Close()
	}
}

func search(w http.ResponseWriter, r *http.Request) {
	term := r.URL.Query().Get("q")
	rows, err := db.Query("SELECT id FROM products WHERE name LIKE ?", "%"+term+"%")
	if err == nil {
		rows.Close()
	}
}

func main() {
	http.HandleFunc("/status", byStatus)
	http.HandleFunc("/name", byName)
	http.HandleFunc("/search", search)
	http.ListenAndServe(":8080", nil)
}
