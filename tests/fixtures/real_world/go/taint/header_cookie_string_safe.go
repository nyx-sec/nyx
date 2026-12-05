package main

import "net/http"

// SAFE: Cookie.String drops CR, LF and ';' from the value, so the request
// value can only become the theme cookie's value.
func Theme(w http.ResponseWriter, r *http.Request) {
	c := http.Cookie{Name: "theme", Value: r.FormValue("theme"), Path: "/"}
	w.Header().Add("Set-Cookie", c.String())
}
