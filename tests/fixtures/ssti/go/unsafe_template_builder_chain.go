// Unsafe: builder calls between New and Parse still compile the request
// value as the template source.

package ssti

import (
	"net/http"
	"strings"
	"text/template"
)

var reportFuncs = template.FuncMap{"upper": strings.ToUpper}

func ReportHandler(w http.ResponseWriter, r *http.Request) {
	src := r.FormValue("layout")
	tpl, err := template.New("report").Funcs(reportFuncs).Delims("[[", "]]").Parse(src)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	tpl.Execute(w, nil)
}
