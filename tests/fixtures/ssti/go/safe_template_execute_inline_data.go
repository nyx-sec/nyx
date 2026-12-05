// Safe: the request value read inline is only the data of a template whose
// source is a package constant.

package ssti

import (
	"net/http"
	"text/template"
)

const welcomeText = "Welcome, {{.}}"

func WelcomeHandler(w http.ResponseWriter, r *http.Request) {
	template.Must(template.New("welcome").Parse(welcomeText)).Execute(w, r.FormValue("name"))
}
