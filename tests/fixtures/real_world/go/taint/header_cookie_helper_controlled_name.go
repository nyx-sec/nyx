package main

import (
	"net/http"
	"net/url"
)

func setSiteCookie(w http.ResponseWriter, name, value string, maxAge int) {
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
	setSiteCookie(w, r.FormValue("choice"), "blue", 3600)
}
