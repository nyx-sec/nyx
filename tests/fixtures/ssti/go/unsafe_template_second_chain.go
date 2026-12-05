// Unsafe: the second of two templates parsed in one statement takes the
// request body as its source.

package ssti

import (
	"net/http"
	"text/template"
)

func PairHandler(w http.ResponseWriter, r *http.Request) {
	body := r.FormValue("body")
	head, page := template.New("head").Parse("<h1>{{.}}</h1>"), template.New("page").Option("missingkey=error").Parse(body)
	head.Execute(w, nil)
	page.Execute(w, nil)
}
