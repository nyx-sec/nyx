package jwt_local_key

import (
	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/sessions"
	"net/http"
	"os"
)

func choose(r *http.Request, store *sessions.CookieStore) {
	localKey := []byte(os.Getenv("APP_TOKEN_KEY"))
	session, _ := store.Get(r, "settings")
	token, err := jwt.Parse(r.Header.Get("Token"), func(t *jwt.Token) (interface{}, error) { return localKey, nil }, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil || !token.Valid {
		return
	}
	claims, _ := token.Claims.(jwt.MapClaims)
	session.Values["theme"] = claims["theme"]
}
