package probes

import (
	"github.com/gorilla/sessions"
	"net/http"
)

func write(r *http.Request, store *sessions.CookieStore, s *sessions.Session) {
	slot := r.FormValue("slot")
	value := r.FormValue("data")
	s.Values[slot] = "default" // request-selected key
	s.Values["literal"] = value // untrusted session value
	constant := "fixed"
	s.Values[constant] = value // untrusted session value
	s.Values[r.FormValue("which")] = "default" // request-selected key
	result, _ := store.Get(r, "s")
	result.Values[slot] = value // request-selected key
	fixed := map[string]string{"left": "one", "right": "two"}[slot]
	result.Values[fixed] = value // untrusted session value
}

type nonSession struct{ Values map[string]any }
type localStore struct{}

func (localStore) Get(r *http.Request, name string) (*nonSession, error) { return &nonSession{}, nil }
func mimic(r *http.Request, repo localStore) {
	slot := r.FormValue("column")
	view, _ := repo.Get(r, "v")
	view.Values[slot] = "fixed"
}
