// Safe: the request value only names the template; the source passed to
// Parse after the builder calls is a constant.

package ssti

import (
	"net/http"
	"strings"
	"text/template"
)

var greetFuncs = template.FuncMap{"upper": strings.ToUpper}

func GreetHandler(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	tpl, err := template.New(name).Funcs(greetFuncs).Parse("Hello, {{upper .}}")
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	tpl.Execute(w, name)
}
