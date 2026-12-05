// Unsafe: raymond renders the request value as the Handlebars source.

package ssti

import (
	"net/http"

	"github.com/aymerick/raymond"
)

func HandlebarsHandler(w http.ResponseWriter, r *http.Request) {
	src := r.FormValue("src")
	out := raymond.MustRender(src, nil)
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(out))
}
