package probes

import (
	sess "github.com/gorilla/sessions"
	"net/http"
)

type fixtureForm struct{}

func (fixtureForm) FormValue(string) string { return "fixed" }

func fakeKey(r fixtureForm, s *sess.Session) {
	key := r.FormValue("column")
	s.Values[key] = "fixed"
}
func goodKey(r *http.Request, s *sess.Session) {
	key := r.FormValue("column")
	s.Values[key] = "fixed" // request-selected key
}
