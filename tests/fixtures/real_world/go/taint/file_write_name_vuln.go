package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func saveNamed(dir, name string, body []byte) error {
	return os.WriteFile(filepath.Join(dir, name), body, 0o600)
}

// VULNERABLE: the request value names the file that is written.
func Upload(w http.ResponseWriter, r *http.Request) {
	if err := saveNamed("/srv/notes", r.FormValue("name"), []byte("ok")); err != nil {
		http.Error(w, "write failed", http.StatusInternalServerError)
	}
}
