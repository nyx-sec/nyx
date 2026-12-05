package main

import (
	"net/http"

	webhttp "example.com/web/http"
)

// VULNERABLE: this Cookie comes from another package, whose String method
// is not net/http's serialiser.
func Pref(w http.ResponseWriter, r *http.Request) {
	c := &webhttp.Cookie{Name: "pref", Value: r.FormValue("pref")}
	w.Header().Add("Set-Cookie", c.String())
}
