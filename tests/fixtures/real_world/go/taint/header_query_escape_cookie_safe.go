package main

import (
	"net/http"
	"net/url"
)

// The cookie value is query-escaped, so it holds only letters, digits,
// `-_.~`, `+` and `%XX` and cannot add a cookie or an attribute.
func setSiteCookie(w http.ResponseWriter, name, value string, maxAge int) {
	cookie := &http.Cookie{Name: name, Value: url.QueryEscape(value), MaxAge: maxAge}
	w.Header().Add("Set-Cookie", cookie.String())
}

func Locale(w http.ResponseWriter, r *http.Request) {
	setSiteCookie(w, "lang", r.URL.Query().Get("lang"), 3600)
}
