// Safe: html/template imported under an alias parses a literal source.  The
// request value only reaches Execute as data.

package ssti

import (
	htmltemplate "html/template"
	"net/http"
)

func AliasConstantHandler(w http.ResponseWriter, r *http.Request) {
	tpl, err := htmltemplate.New("greet").Parse("<p>Hello {{.}}</p>")
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	tpl.Execute(w, r.FormValue("name"))
}
