// Safe: the request value read inline only names the template; its source
// is a package variable that holds a constant.

package ssti

import (
	"net/http"
	"text/template"
)

var bannerText = "<h1>{{.}}</h1>"

func BannerHandler(w http.ResponseWriter, r *http.Request) {
	tpl := template.Must(template.New(r.FormValue("name")).Parse(bannerText))
	tpl.Execute(w, "news")
}
