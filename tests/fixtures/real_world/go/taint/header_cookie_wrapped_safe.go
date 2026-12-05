package main

import (
	"fmt"
	"net/http"
)

// SAFE: the serialised cookie is wrapped in a format call that only appends
// a fixed attribute, so the request value is still only the cookie's value.
func Embed(w http.ResponseWriter, r *http.Request) {
	c := &http.Cookie{Name: "embed", Value: r.FormValue("embed"), Secure: true}
	w.Header().Add("Set-Cookie", fmt.Sprintf("%s; Partitioned", c.String()))
}
