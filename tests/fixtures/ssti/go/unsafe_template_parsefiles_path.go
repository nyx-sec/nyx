// Unsafe: ParseFiles reads the file the request names and runs it as a
// template.

package ssti

import (
	"net/http"
	"html/template"
)

func PageFileHandler(w http.ResponseWriter, r *http.Request) {
	page := r.URL.Query().Get("page")
	tpl, err := template.ParseFiles(page)
	if err != nil {
		http.Error(w, err.Error(), 404)
		return
	}
	tpl.Execute(w, nil)
}
