package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func saveNote(dir, body string) error {
	return os.WriteFile(filepath.Join(dir, "note.txt"), []byte(body), 0o600)
}

// SAFE: the request value is the file content; the path is fixed.
func Note(w http.ResponseWriter, r *http.Request) {
	if err := saveNote("/srv/notes", r.FormValue("body")); err != nil {
		http.Error(w, "write failed", http.StatusInternalServerError)
	}
}
