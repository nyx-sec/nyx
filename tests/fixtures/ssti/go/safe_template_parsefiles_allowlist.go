// Safe: the page name must be a key of a fixed allow-list before it is
// joined into the template path.

package ssti

import (
	"net/http"
	"html/template"
)

var knownPages = map[string]bool{"index": true, "about": true}

func KnownPageHandler(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("page")
	if !knownPages[name] {
		http.Error(w, "not found", 404)
		return
	}
	tpl, err := template.ParseFiles("pages/" + name + ".tmpl")
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	tpl.Execute(w, nil)
}
