package main

import "net/http"

func Accent(w http.ResponseWriter, r *http.Request) {
	raw := r.FormValue("preference")
	c := &http.Cookie{
		Name: raw,
		Value: "blue",
	}
	w.Header().Set("Set-Cookie", c.String())
}
