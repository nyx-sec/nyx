// Safe: the request values read inline only pick the action delimiters of a
// template whose source is a package constant.

package ssti

import (
	"html/template"
	"net/http"
)

const markerPage = "<p>[[.]]</p>"

func MarkerHandler(w http.ResponseWriter, r *http.Request) {
	tpl := template.Must(template.New("marker").Delims(r.FormValue("l"), r.FormValue("r")).Parse(markerPage))
	tpl.Execute(w, "ok")
}
