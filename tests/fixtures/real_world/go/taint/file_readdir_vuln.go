package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
)

// VULNERABLE: Join does not stop `..`, so the listing can be of any directory.
func List(w http.ResponseWriter, r *http.Request) {
	dir := filepath.Join("/srv/share", r.URL.Query().Get("dir"))
	entries, err := os.ReadDir(dir)
	if err != nil {
		http.Error(w, "list failed", http.StatusInternalServerError)
		return
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	json.NewEncoder(w).Encode(names)
}
