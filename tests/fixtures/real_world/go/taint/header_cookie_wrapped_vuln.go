package main

import (
	"fmt"
	"net/http"
)

// VULNERABLE: the format call also appends a raw request value after the
// serialised cookie, which can add any attribute.
func Embed(w http.ResponseWriter, r *http.Request) {
	c := &http.Cookie{Name: "embed", Value: "1"}
	w.Header().Add("Set-Cookie", fmt.Sprintf("%s; %s", c.String(), r.FormValue("attr")))
}
