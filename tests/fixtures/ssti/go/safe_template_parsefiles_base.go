// Safe: filepath.Base keeps only the last path element, so the file comes
// from the server's own template directory.

package ssti

import (
	"net/http"
	"path/filepath"
	"text/template"
)

func ThemeFileHandler(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("theme")
	tpl, err := template.ParseFiles(filepath.Join("themes", filepath.Base(name)))
	if err != nil {
		http.Error(w, err.Error(), 404)
		return
	}
	tpl.Execute(w, nil)
}
