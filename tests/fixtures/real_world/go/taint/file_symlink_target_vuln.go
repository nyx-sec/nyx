package main

import (
	"net/http"
	"os"
)

// VULNERABLE: the link name is fixed but the request value picks what it
// points at, so later reads through the link reach any file.
func Pin(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("target")
	if err := os.Symlink(target, "/srv/links/current"); err != nil {
		http.Error(w, "link failed", http.StatusInternalServerError)
	}
}
