package main

import "net/http"

// VULNERABLE: the cookie is built from the request, and its raw Value field
// (not the serialised cookie) becomes the Location header.
func Back(w http.ResponseWriter, r *http.Request) {
	c := &http.Cookie{Name: "back", Value: r.FormValue("back")}
	w.Header().Set("Location", c.Value)
	w.WriteHeader(http.StatusFound)
}
