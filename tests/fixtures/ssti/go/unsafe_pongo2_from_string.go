// Unsafe: pongo2 compiles the request value as a template.

package ssti

import (
	"net/http"

	"github.com/flosch/pongo2/v6"
)

func Pongo2Handler(w http.ResponseWriter, r *http.Request) {
	tpl, err := pongo2.FromString(r.FormValue("tpl"))
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	tpl.ExecuteWriter(pongo2.Context{}, w)
}
