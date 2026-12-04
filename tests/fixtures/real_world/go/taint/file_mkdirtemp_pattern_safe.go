package main

import (
	"net/http"
	"os"
)

// SAFE: the directory is fixed.  MkdirTemp rejects a name pattern that holds
// a path separator, so the request value only shapes the new name.
func Scratch(w http.ResponseWriter, r *http.Request) {
	dir, err := os.MkdirTemp("/srv/scratch", r.FormValue("label")+"-*")
	if err != nil {
		http.Error(w, "create failed", http.StatusInternalServerError)
		return
	}
	_ = dir
	w.WriteHeader(http.StatusNoContent)
}
