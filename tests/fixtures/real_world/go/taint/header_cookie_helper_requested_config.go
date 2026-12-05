package example

import (
	"net/http"
	"net/url"
)

type options struct {
	Path     string
	SameSite http.SameSite
}

func storeChoice(w http.ResponseWriter, name, value string, opts options) {
	if name == "" {
		return
	}
	c := &http.Cookie{
		Name:     name,
		Value:    url.QueryEscape(value),
		Path:     opts.Path,
		SameSite: opts.SameSite,
	}
	w.Header().Add("Set-Cookie", c.String())
}

func choose(w http.ResponseWriter, r *http.Request) {
	storeChoice(w, "accent", "blue", options{Path: r.FormValue("path")})
}
