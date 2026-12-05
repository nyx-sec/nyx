package main

import (
	"net/http"
	"net/url"
)

func setSiteCookie(w http.ResponseWriter, name, value string, maxAge int) {
	name = value
	cookie := &http.Cookie{
		Name:     name,
		Value:    url.QueryEscape(value),
		MaxAge:   maxAge,
		Path:     "/",
		HttpOnly: true,
	}
	w.Header().Add("Set-Cookie", cookie.String())
}

func Locale(w http.ResponseWriter, r *http.Request) {
	setSiteCookie(w, "accent", r.FormValue("choice"), 3600)
}
