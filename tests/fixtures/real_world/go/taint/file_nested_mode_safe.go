package main

import (
	"io/fs"
	"log"
	"net/http"
	"os"
	"strconv"
)

func check(err error) {
	if err != nil {
		log.Print(err)
	}
}

// SAFE: the path of each call is fixed.  The request value only sets the
// permission bits, which are not part of the path.
func SetMode(w http.ResponseWriter, r *http.Request) {
	m, _ := strconv.ParseUint(r.FormValue("mode"), 8, 32)
	check(os.MkdirAll("/srv/data/cache", os.FileMode(m)))
	log.Println(os.Chmod("/srv/data/cache", os.FileMode(m)))
	w.WriteHeader(http.StatusNoContent)
}

// SAFE: the directory is fixed, and a conforming fs.FS rejects a name that
// fails fs.ValidPath.
func AssetSize(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	b, err := fs.ReadFile(os.DirFS("/srv/assets"), name)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	log.Println(len(b))
	w.WriteHeader(http.StatusNoContent)
}
