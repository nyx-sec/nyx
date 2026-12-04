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
	token, _ := jwt.Parse(r.Header.Get("Token"), func(t *jwt.Token) (interface{}, error) { return localKey, nil }, jwt.WithValidMethods([]string{"HS256"}))
	claims, _ := token.Claims.(jwt.MapClaims)
	session.Values["theme"] = claims["theme"]
}
