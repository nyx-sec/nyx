package main

import (
	"log"
	"net/http"
	"os"
)

// VULNERABLE: the request value is the path os.Chmod changes, though the call
// sits in the arguments of the log call.
func Unlock(w http.ResponseWriter, r *http.Request) {
	p := r.FormValue("path")
	log.Println("chmod", os.Chmod(p, 0o600))
	w.WriteHeader(http.StatusNoContent)
}
