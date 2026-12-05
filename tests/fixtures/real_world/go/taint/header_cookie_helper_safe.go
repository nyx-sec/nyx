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

// SAFE: the query value is stored as the lang cookie's value through the
// helper's cookie serialiser.
func Locale(w http.ResponseWriter, r *http.Request) {
	setSiteCookie(w, "lang", r.URL.Query().Get("lang"), 3600)
}
