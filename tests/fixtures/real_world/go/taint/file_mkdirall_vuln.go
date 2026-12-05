package main

import (
	"net/http"
	"os"
	"path/filepath"
)

// VULNERABLE: the request value names the directory tree that is created.
func MakeAlbum(w http.ResponseWriter, r *http.Request) {
	dir := filepath.Join("/srv/albums", r.FormValue("album"))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		http.Error(w, "create failed", http.StatusInternalServerError)
	}
}
