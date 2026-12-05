// Safe for template injection: the Handlebars source is a package constant
// and the request value is the URL the rendered body is posted to, which is
// server-side request forgery and stays reported as such.

package ssti

import (
	"net/http"
	"strings"

	"github.com/aymerick/raymond"
)

const pingBody = `{"text": "{{msg}}"}`

func PingHandler(w http.ResponseWriter, r *http.Request) {
	req, err := http.NewRequest("POST", r.FormValue("hook"), strings.NewReader(raymond.MustRender(pingBody, map[string]string{"msg": "ping"})))
	if err != nil {
		return
	}
	http.DefaultClient.Do(req)
}
