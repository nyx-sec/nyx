package sample

import (
	"github.com/gorilla/sessions"
	"net/http"
	"strings"
)

var transform = strings.NewReplacer(" ", "_")

func save(w http.ResponseWriter, r *http.Request, store *sessions.CookieStore) {
	s, err := store.Get(r, "settings")
	if err != nil {
		return
	}
	input := r.FormValue("handle")
	value := transform.Replace(input)
	s.Values["handle"] = value
	s.Save(r, w)
}
