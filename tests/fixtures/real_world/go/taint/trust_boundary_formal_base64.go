package sample

import (
	"encoding/base64"
	"github.com/gorilla/sessions"
	"net/http"
)

func save(w http.ResponseWriter, r *http.Request, store *sessions.CookieStore, enc *base64.Encoding) {
	s, err := store.Get(r, "settings")
	if err != nil {
		return
	}
	input := r.FormValue("handle")
	value := enc.EncodeToString([]byte(input))
	s.Values["handle"] = value
	s.Save(r, w)
}
