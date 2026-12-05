package probes

import (
	sess "github.com/gorilla/sessions"
	"net/http"
	"net/url"
)

func assembled(r *http.Request, s *sess.Session) {
	m := map[string]string{}
	m["theme"] = r.FormValue("selected")
	for k := range m {
		s.Values[k] = "fixed"
	}
	v := url.Values{}
	v.Set("theme", r.FormValue("selected"))
	for k := range v {
		s.Values[k] = "fixed"
	}
	name := r.FormValue("field")
	controlled := map[string]string{name: "value"}
	for k := range controlled {
		s.Values[k] = "fixed" // request-selected key
	}
}
