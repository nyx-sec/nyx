package main

import (
	"net/http"
	"os"
	"path/filepath"
)

// VULNERABLE: the request value picks the directory the temp dir is made in.
func TeamScratch(w http.ResponseWriter, r *http.Request) {
	parent := filepath.Join("/srv/scratch", r.FormValue("team"))
	if _, err := os.MkdirTemp(parent, "job-*"); err != nil {
		http.Error(w, "create failed", http.StatusInternalServerError)
	}
}
