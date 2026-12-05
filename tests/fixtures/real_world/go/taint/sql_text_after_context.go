package main

import (
	"context"
	"net/http"
)

type Conn interface {
	Query(ctx context.Context, sql string, args ...any) (any, error)
}

var conn Conn

func lookup(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	conn.Query(r.Context(), "SELECT name FROM users WHERE id = "+id)
}

func main() {
	http.HandleFunc("/lookup", lookup)
	http.ListenAndServe(":8080", nil)
}
