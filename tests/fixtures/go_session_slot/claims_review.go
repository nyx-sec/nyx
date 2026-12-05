package probes

import (
	"net/http"

	tok "github.com/golang-jwt/jwt/v5"
	sess "github.com/gorilla/sessions"
)

type stores struct{ Primary, Secondary *sess.Session }
type other struct{ Values map[interface{}]interface{} }
type custom interface {
	ParseUnverified(string, tok.Claims) (*tok.Token, []string, error)
}

var reader custom

func paired(r *http.Request, p stores, o *other) {
	t, _, _ := tok.NewParser().ParseUnverified(r.FormValue("packet"), tok.MapClaims{})
	d := t.Claims.(tok.MapClaims)
	p.Primary.Values["first"] = d["subject"]      // unverified session claim
	p.Secondary.Values["second"] = d["attribute"] // unverified session claim
	o.Values["third"] = d["attribute"]
}

func lateUse(r *http.Request, s *sess.Session, consume func(tok.MapClaims)) {
	t, _, _ := tok.NewParser().ParseUnverified(r.FormValue("packet"), tok.MapClaims{})
	d := t.Claims.(tok.MapClaims)
	s.Values["first"] = d["a"] // unverified session claim
	consume(d)
}

func scopedParser(r *http.Request, s *sess.Session) {
	if r.Method == "X" {
		reader := tok.NewParser()
		_ = reader
	}
	t, _, _ := reader.ParseUnverified(r.FormValue("packet"), tok.MapClaims{})
	d := t.Claims.(tok.MapClaims)
	s.Values["first"] = d["a"]
}

func checkedAfter(r *http.Request, s *sess.Session, authenticate func(string) bool) {
	raw := r.FormValue("packet")
	t, _, _ := tok.NewParser().ParseUnverified(raw, tok.MapClaims{})
	if !authenticate(raw) {
		return
	}
	d := t.Claims.(tok.MapClaims)
	s.Values["first"] = d["a"]
}

func unrelatedAfter(r *http.Request, s *sess.Session, verifyJob func()) {
	t, _, _ := tok.NewParser().ParseUnverified(r.FormValue("packet"), tok.MapClaims{})
	d := t.Claims.(tok.MapClaims)
	s.Values["first"] = d["a"] // unverified session claim
	verifyJob()
}

func afterMapChange(r *http.Request, s *sess.Session) {
	t, _, _ := tok.NewParser().ParseUnverified(r.FormValue("packet"), tok.MapClaims{})
	d := t.Claims.(tok.MapClaims)
	s.Values["first"] = d["a"] // unverified session claim
	d["a"] = "display"
	s.Values["next"] = d["a"]
}

func passedClaim(r *http.Request, s *sess.Session, authorize func(interface{}) bool) {
	t, _, _ := tok.NewParser().ParseUnverified(r.FormValue("packet"), tok.MapClaims{})
	d := t.Claims.(tok.MapClaims)
	value := d["a"]
	if !authorize(value) {
		return
	}
	s.Values["first"] = d["a"]
}

func replacedHeader(r *http.Request, s *sess.Session, issued string) {
	r.Header.Set("Packet", issued)
	t, _, _ := tok.NewParser().ParseUnverified(r.Header.Get("Packet"), tok.MapClaims{})
	d := t.Claims.(tok.MapClaims)
	s.Values["stored"] = d["a"]
}

func checkedMap(r *http.Request, s *sess.Session) {
	token, _, _ := tok.NewParser().ParseUnverified(r.FormValue("packet"), tok.MapClaims{})
	m := token.Claims.(tok.MapClaims)
	memo := make(map[string]interface{})
	memo["seen"] = m["display"]
	if memo["seen"] != "scheduled" {
		return
	}
	s.Values["label"] = m["display"]
}
