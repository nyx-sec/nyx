package controls

import (
	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/sessions"
	"net/http"
	"os"
)

var localKey = []byte(os.Getenv("APP_TOKEN_KEY"))

func choose(r *http.Request, store *sessions.CookieStore) {
	session, _ := store.Get(r, "settings")
	token, err := jwt.Parse(r.Header.Get("Token"), func(t *jwt.Token) (interface{}, error) { return []byte(r.FormValue("preference")), nil }, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil || !token.Valid {
		return
	}
	claims, _ := token.Claims.(jwt.MapClaims)
	session.Values["theme"] = claims["theme"]
}
