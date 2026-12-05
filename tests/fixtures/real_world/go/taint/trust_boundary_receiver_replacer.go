package sample

import (
	"github.com/gorilla/sessions"
	"net/http"
	"strings"
)

func save(w http.ResponseWriter, r *http.Request, store *sessions.CookieStore, normalize *strings.Replacer) {
	s, err := store.Get(r, "settings")
	if err != nil {
		return
	}
	input := r.FormValue("handle")
	value := normalize.Replace(input)
	s.Values["handle"] = value
	s.Save(r, w)
}
