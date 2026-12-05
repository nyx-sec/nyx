package probes

import (
	"fmt"
	sess "github.com/gorilla/sessions"
	"net/http"
)

type localHeaders struct{}

func (localHeaders) Get(string) string { return "fixed" }

type localRequest struct{ Header localHeaders }

func localHeader(r localRequest, s *sess.Session) {
	key := r.Header.Get("demo")
	s.Values[key] = "fixed" // safe local method
}

func httpHeader(r *http.Request, s *sess.Session) {
	key := r.Header.Get("demo")
	s.Values[key] = "fixed" // request-selected key
}

func switchPrelude(r *http.Request, s *sess.Session) {
	key := r.FormValue("mode")
	switch key {
	case "a", "b":
		value := 3
		s.Values[key] = value // safe finite keys
	default:
		s.Values[key] = 3 // request-selected key
	}
}

func groups(r *http.Request, s *sess.Session) {
	key := r.FormValue("mode")
	table := map[string]string{"hot": "h", "cold": "c"}
	mapped := table[key]
	fmt.Print(mapped)
	s.Values[mapped] = "sample" // safe finite map
}

func unrelatedAlias(r *http.Request, s *sess.Session) {
	key := r.FormValue("mode")
	fixed := map[string]string{"hot": "h"}[key]
	dynamic := key
	s.Values[fixed] = "sample"   // safe finite map
	s.Values[dynamic] = "sample" // request-selected key
}

func helperKeys(s *sess.Session, r *http.Request) {
	safe := ownForm()
	s.Values[safe] = "fixed"
	key := incomingForm(r)
	s.Values[key] = "fixed" // request-selected key
}
