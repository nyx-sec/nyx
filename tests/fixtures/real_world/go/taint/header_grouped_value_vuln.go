package main

import "net/http"

// `name, value string` declares two formals; the request value is the second.
func setHeader(w http.ResponseWriter, name, value string) {
	w.Header().Set(name, value)
}

// VULNERABLE: the query value becomes the Location header unescaped.
func Next(w http.ResponseWriter, r *http.Request) {
	setHeader(w, "Location", r.URL.Query().Get("next"))
	w.WriteHeader(http.StatusFound)
}
