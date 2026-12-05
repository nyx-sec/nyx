package main

import "net/http"

type Pref struct{ V string }

func (p Pref) String() string { return p.V }

type Holder struct{ HttpCookie Pref }

// VULNERABLE: the field is only named like a cookie; its String method
// returns the raw request value, which becomes the Location header.
func Next(w http.ResponseWriter, r *http.Request) {
	h := Holder{HttpCookie: Pref{V: r.FormValue("next")}}
	loc := h.HttpCookie.String()
	w.Header().Set("Location", loc)
}
