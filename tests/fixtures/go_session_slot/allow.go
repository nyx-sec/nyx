package probes

import (
	sess "github.com/gorilla/sessions"
	"net/http"
)

func finite(r *http.Request, s *sess.Session) {
	key := r.FormValue("column")
	switch key {
	case "left", "right":
		s.Values[key] = "fixed"
	}
	if key == "one" {
		s.Values[key] = "fixed"
	}
	if key == "one" || key == "two" {
		s.Values[key] = "fixed"
	}
	if key != "one" {
		s.Values[key] = "fixed" // request-selected key
	}
}

func rewritten(r *http.Request, s *sess.Session) {
	key := r.FormValue("column")
	if key == "one" {
		key = r.FormValue("replacement")
		s.Values[key] = "fixed" // request-selected key
	}
	switch key {
	default:
		fallthrough
	case "other":
		s.Values[key] = "fixed" // request-selected key
	}
}

func guardedHeader(r *http.Request, s *sess.Session) {
	for key := range r.Header {
		switch key {
		case "left", "right":
			s.Values[key] = "fixed"
		}
	}
}
