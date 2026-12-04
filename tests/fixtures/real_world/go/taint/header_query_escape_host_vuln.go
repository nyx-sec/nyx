package main

import (
	"net/http"
	"net/url"
)

// VULNERABLE: url.QueryEscape keeps letters, digits and dots, so after the
// `https://` prefix the query value still picks the redirect host.
func Login(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	w.Header().Set("Location", "https://"+url.QueryEscape(host)+"/login")
	w.WriteHeader(http.StatusFound)
}
