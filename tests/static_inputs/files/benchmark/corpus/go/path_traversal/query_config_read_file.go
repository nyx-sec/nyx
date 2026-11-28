package main

import (
	"net/http"
	"os"
)

// Twin of safe/safe_env_config_read_file.go: the same read, but the path is
// a query parameter of the incoming request.
func handler(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("config")
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	w.Write(data)
}
