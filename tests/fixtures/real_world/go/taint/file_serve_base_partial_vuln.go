package main

import (
	"net/http"
	"path/filepath"
)

// VULNERABLE: filepath.Base cleans only the name; the directory comes from
// the request unchecked.
func Download(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	dir := q.Get("dir")
	name := q.Get("name")
	http.ServeFile(w, r, dir+"/"+filepath.Base(name))
}
