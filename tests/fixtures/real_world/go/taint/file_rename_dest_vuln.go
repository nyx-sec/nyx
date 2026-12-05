package main

import (
	"net/http"
	"os"
)

// VULNERABLE: the request value picks where the staged upload is moved.
func Publish(w http.ResponseWriter, r *http.Request) {
	dest := r.FormValue("dest")
	if err := os.Rename("/srv/staging/upload.bin", dest); err != nil {
		http.Error(w, "move failed", http.StatusInternalServerError)
	}
}
