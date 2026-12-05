package sample

import (
	"github.com/gorilla/sessions"
	"golang.org/x/oauth2"
	"net/http"
)

func save(w http.ResponseWriter, r *http.Request, store *sessions.CookieStore, cfg *oauth2.Config) {
	s, err := store.Get(r, "settings")
	if err != nil {
		return
	}
	input := r.FormValue("handle")
	token, err := cfg.Exchange(r.Context(), input)
	if err != nil {
		return
	}
	token.AccessToken = input
	value := token.AccessToken
	s.Values["handle"] = value
	s.Save(r, w)
}
