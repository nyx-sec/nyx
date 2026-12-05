package probes

import (
	"net/http"
	"strings"

	tokenlib "github.com/golang-jwt/jwt/v5"
	sess "github.com/gorilla/sessions"
)

func saveProjection(r *http.Request, s *sess.Session) {
	raw := strings.TrimPrefix(r.Header.Get("X-Message"), "Signed ")
	tok, _, err := tokenlib.NewParser().ParseUnverified(raw, tokenlib.MapClaims{})
	if err != nil || tok == nil {
		return
	}
	fields, _ := tok.Claims.(tokenlib.MapClaims)
	s.Values["first"] = fields["a"]  // unverified session claim
	s.Values["second"] = fields["b"] // unverified session claim
	s.Values["other"] = "constant"
}

func directForm(r *http.Request, s *sess.Session) {
	tok, _, _ := tokenlib.NewParser().ParseUnverified(r.FormValue("payload"), tokenlib.MapClaims{})
	if tok != nil {
		fields := tok.Claims.(tokenlib.MapClaims)
		s.Values["stored"] = fields["reading"] // unverified session claim
	}
}

func replacedClaims(r *http.Request, s *sess.Session) {
	tok, _, _ := tokenlib.NewParser().ParseUnverified(r.FormValue("payload"), tokenlib.MapClaims{})
	fields := tok.Claims.(tokenlib.MapClaims)
	alias := fields
	alias["reading"] = "pinned"
	s.Values["stored"] = fields["reading"]
}

func checkedSignature(r *http.Request, s *sess.Session, key tokenlib.Keyfunc) {
	raw := r.FormValue("payload")
	tok, _, _ := tokenlib.NewParser().ParseUnverified(raw, tokenlib.MapClaims{})
	if _, err := tokenlib.Parse(raw, key); err != nil {
		return
	}
	fields := tok.Claims.(tokenlib.MapClaims)
	s.Values["stored"] = fields["reading"]
}

type sessionGrant struct{ Signed, Echo string }
type sessionIssuer interface {
	Issue(string, ...string) (sessionGrant, error)
}

func issuedResult(r *http.Request, s *sess.Session, issuer sessionIssuer) {
	grant, err := issuer.Issue(r.FormValue("subject"))
	if err != nil {
		return
	}
	s.Values["credential"] = grant.Signed
	tok, _, _ := tokenlib.NewParser().ParseUnverified(grant.Signed, tokenlib.MapClaims{})
	fields := tok.Claims.(tokenlib.MapClaims)
	s.Values["stored"] = fields["reading"]
}

func sessionPair(input string, extra ...string) (string, string) { return "issued", input }

func siblingResult(r *http.Request, s *sess.Session) {
	issued, _ := sessionPair(r.FormValue("subject"))
	tok, _, _ := tokenlib.NewParser().ParseUnverified(issued, tokenlib.MapClaims{})
	fields := tok.Claims.(tokenlib.MapClaims)
	s.Values["stored"] = fields["reading"]
}

func checkedByApplication(r *http.Request, s *sess.Session, authenticate func(string) bool) {
	raw := r.FormValue("packet")
	if !authenticate(raw) {
		return
	}
	tok, _, _ := tokenlib.NewParser().ParseUnverified(raw, tokenlib.MapClaims{})
	fields := tok.Claims.(tokenlib.MapClaims)
	s.Values["stored"] = fields["reading"]
}

var sharedClaims = tokenlib.MapClaims{"reading": "fixed"}

func separateScope(r *http.Request, s *sess.Session) {
	tok, _, _ := tokenlib.NewParser().ParseUnverified(r.FormValue("packet"), tokenlib.MapClaims{})
	if tok != nil {
		sharedClaims := tok.Claims.(tokenlib.MapClaims)
		s.Values["inner"] = sharedClaims["reading"] // unverified session claim
	}
	s.Values["outer"] = sharedClaims["reading"]
}
