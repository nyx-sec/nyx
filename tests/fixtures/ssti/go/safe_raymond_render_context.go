// Safe: raymond renders a constant Handlebars source; the request value is
// only context data.

package ssti

import (
	"net/http"

	"github.com/aymerick/raymond"
)

func GreetingHandler(w http.ResponseWriter, r *http.Request) {
	out, err := raymond.Render("<p>Hi {{name}}</p>", map[string]string{"name": r.FormValue("name")})
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(out))
}
