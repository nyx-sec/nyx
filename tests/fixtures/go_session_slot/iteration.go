package probes

import (
	"encoding/json"
	sess "github.com/gorilla/sessions"
	"net/http"
)

func iterate(req *http.Request, s *sess.Session) {
	for k := range req.Header {
		s.Values[k] = "fixed" // request-selected key
	}
	for k := range req.Form {
		s.Values[k] = "fixed" // request-selected key
	}
	var body map[string]string
	json.NewDecoder(req.Body).Decode(&body)
	for k := range body {
		s.Values[k] = "fixed" // request-selected key
	}
	fixedKeys := map[string]string{"left": req.FormValue("value")}
	for k := range fixedKeys {
		s.Values[k] = "fixed"
	}
	for i := range req.Header.Values("slot") {
		s.Values[i] = "fixed"
	}
}
