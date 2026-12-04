// Unsafe: text/template imported under an alias.  The request value is the
// template source, the same flow as unsafe_template_parse.go.

package ssti

import (
	"net/http"
	texttemplate "text/template"
)

func AliasHandler(w http.ResponseWriter, r *http.Request) {
	src := r.FormValue("layout")
	tpl, err := texttemplate.New("page").Parse(src)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	tpl.Execute(w, nil)
}
