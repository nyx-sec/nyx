package main

import (
	stdhttp "net/http"
	"strings"
)

// The redirect echoes the inbound request's own URL with a slash added, so
// it stays on the same origin even though net/http is imported under an
// alias.
func addSlash(w stdhttp.ResponseWriter, r *stdhttp.Request) {
	if !strings.HasSuffix(r.URL.Path, "/") {
		stdhttp.Redirect(w, r, r.URL.String(), stdhttp.StatusMovedPermanently)
	}
}

// The destination comes from the query string.
func next(w stdhttp.ResponseWriter, r *stdhttp.Request) {
	target := r.FormValue("next")
	stdhttp.Redirect(w, r, target, stdhttp.StatusFound)
}

func main() {
	stdhttp.HandleFunc("/docs", addSlash)
	stdhttp.HandleFunc("/next", next)
	stdhttp.ListenAndServe(":8080", nil)
}
