// Unsafe: the request value read inline is the source of a template that is
// parsed and executed in one statement.

package ssti

import (
	"net/http"
	"text/template"
)

func InlineExecuteHandler(w http.ResponseWriter, r *http.Request) {
	template.Must(template.New("t").Parse(r.FormValue("tpl"))).Execute(w, nil)
}
