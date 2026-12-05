// Unsafe: the glob pattern of a Must-wrapped ParseGlob chain comes from the
// request.

package ssti

import (
	"net/http"
	tmpl "text/template"
)

func ThemeHandler(w http.ResponseWriter, r *http.Request) {
	pattern := r.FormValue("theme")
	tpl := tmpl.Must(tmpl.New("").ParseGlob(pattern))
	tpl.Execute(w, nil)
}
