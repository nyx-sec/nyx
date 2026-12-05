package main

import (
	"fmt"
	"net/http"
)

func Accent(w http.ResponseWriter, r *http.Request) {
	c := &http.Cookie{Name: "accent", Value: r.FormValue("preference")}
	w.Header().Set("Set-Cookie", fmt.Sprintf("%q", c.String()))
}
