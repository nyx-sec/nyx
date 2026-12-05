package main

import (
	"database/sql"
	"net/http"
	"os"

	"github.com/golang-jwt/jwt/v5"
	gsessions "github.com/gorilla/sessions"
)

var store = gsessions.NewCookieStore([]byte(os.Getenv("SESSION_KEY")))
var db *sql.DB
var signingKey = []byte(os.Getenv("JWT_KEY"))

type formCache struct {
	Values map[string]string
}

func setConstant(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "app")
	session.Values["role"] = "user"
	session.Save(r, w)
}

func setOverwritten(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "app")
	role := r.FormValue("role")
	role = "user"
	session.Values["role"] = role
	session.Save(r, w)
}

func setFromDatabase(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "app")
	var role string
	name := r.FormValue("name")
	if err := db.QueryRow("SELECT role FROM users WHERE name = ?", name).Scan(&role); err != nil {
		return
	}
	session.Values["role"] = role
	session.Save(r, w)
}

func setFromVerifiedToken(w http.ResponseWriter, r *http.Request) {
	token, err := jwt.Parse(r.Header.Get("Authorization"), func(t *jwt.Token) (interface{}, error) {
		return signingKey, nil
	}, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil || !token.Valid {
		return
	}
	claims, _ := token.Claims.(jwt.MapClaims)
	session, _ := store.Get(r, "app")
	session.Values["sub"] = claims["sub"]
	session.Save(r, w)
}

func fillCache(c *formCache, r *http.Request) {
	c.Values["q"] = r.FormValue("q")
}
