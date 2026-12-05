package main

import "net/http"

type rawLabel string

func (v rawLabel) String() string { return string(v) }

func RawLabel(w http.ResponseWriter, r *http.Request) {
	HttpCookie := rawLabel(r.FormValue("label"))
	label := HttpCookie.String()
	w.Header().Set("Location", label)
}
