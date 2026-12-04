package main

import (
	"net/http"
	"os"
	"path/filepath"
)

// `dir, name string` declares two formals; the request value is the second.
func readReport(dir, name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(dir, name))
}

// VULNERABLE: the query value picks the file that is read.
func downloadReport(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	data, err := readReport("/srv/reports", name)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	_ = data
}
