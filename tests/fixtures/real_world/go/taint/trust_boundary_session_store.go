package main

import (
	"net/http"

	"github.com/alexedwards/scs/v2"
	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	gsessions "github.com/gorilla/sessions"
	"github.com/labstack/echo-contrib/session"
	"github.com/labstack/echo/v4"
)

var store = gsessions.NewCookieStore([]byte("signing-key"))

func setRole(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "app")
	session.Values["role"] = r.FormValue("role")
	session.Save(r, w)
}

func setTheme(w http.ResponseWriter, r *http.Request) {
	theme := r.URL.Query().Get("theme")
	sess, err := SessionStore.Get(r, "prefs")
	if err != nil {
		return
	}
	sess.Values["theme"] = theme
	sess.Save(r, w)
}

func setKey(w http.ResponseWriter, r *http.Request) {
	key := r.FormValue("key")
	sess, _ := SessionStore.Get(r, "prefs")
	sess.Values[key] = true
	sess.Save(r, w)
}

func ginLogin(c *gin.Context) {
	s := sessions.Default(c)
	s.Set("user", c.Query("user"))
	s.Save()
}

func scsLogin(sm *scs.SessionManager, w http.ResponseWriter, r *http.Request) {
	sm.Put(r.Context(), "user", r.FormValue("user"))
}

func echoLogin(c echo.Context) error {
	sess, err := session.Get("app", c)
	if err != nil {
		return err
	}
	sess.Values["user"] = c.QueryParam("user")
	return sess.Save(c.Request(), c.Response())
}
