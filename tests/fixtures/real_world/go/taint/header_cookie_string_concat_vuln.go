package main

import "net/http"

// VULNERABLE: the serialised cookie is clean, but the raw query value is
// appended after it and picks the cookie's domain.
func Share(w http.ResponseWriter, r *http.Request) {
	c := &http.Cookie{Name: "share", Value: "1"}
	w.Header().Add("Set-Cookie", c.String()+"; Domain="+r.FormValue("domain"))
}
