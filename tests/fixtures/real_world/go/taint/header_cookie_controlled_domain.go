package main

import "net/http"

func Accent(w http.ResponseWriter, r *http.Request) {
	raw := r.FormValue("preference")
	c := &http.Cookie{
		Name: "accent",
		Value: "blue",
		Domain: raw,
	}
	w.Header().Set("Set-Cookie", c.String())
}
