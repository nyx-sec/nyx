package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// SAFE: Join cleans the path and the check keeps it under the root.
func CountShared(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("dir")
	dir := filepath.Join("/srv/share", name)
	if !strings.HasPrefix(dir, "/srv/share/") {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		http.Error(w, "list failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("X-Entries", strconv.Itoa(len(entries)))
}
