package controls

import (
	"net/http"
	"os"

	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/sessions"
)

func replacedCallbackKey(r *http.Request, store *sessions.CookieStore) {
	localKey := []byte(os.Getenv("APP_TOKEN_KEY"))
	session, _ := store.Get(r, "settings")
	token, err := jwt.Parse(r.Header.Get("Token"), func(t *jwt.Token) (key interface{}, failure error) {
		defer func() { key = []byte(r.FormValue("key")) }()
		return localKey, nil
	}, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil || !token.Valid {
		return
	}
	claims, _ := token.Claims.(jwt.MapClaims)
	session.Values["theme"] = claims["theme"]
}

func replacedTokenClaims(r *http.Request, store *sessions.CookieStore) {
	localKey := []byte(os.Getenv("APP_TOKEN_KEY"))
	session, _ := store.Get(r, "settings")
	token, err := jwt.Parse(r.Header.Get("Token"), func(t *jwt.Token) (interface{}, error) {
		t.Claims = jwt.MapClaims{"theme": r.FormValue("theme")}
		return localKey, nil
	}, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil || !token.Valid {
		return
	}
	claims, _ := token.Claims.(jwt.MapClaims)
	session.Values["theme"] = claims["theme"]
}

func unchangedNamedKey(r *http.Request, store *sessions.CookieStore) {
	localKey := []byte(os.Getenv("APP_TOKEN_KEY"))
	session, _ := store.Get(r, "settings")
	token, err := jwt.Parse(r.Header.Get("Token"), func(t *jwt.Token) (key interface{}, failure error) {
		if t.Method == nil {
			return nil, jwt.ErrSignatureInvalid
		}
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, jwt.ErrSignatureInvalid
		}
		return localKey, nil
	}, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil || !token.Valid {
		return
	}
	claims, _ := token.Claims.(jwt.MapClaims)
	session.Values["theme"] = claims["theme"]
}

func replacedSharedClaims(r *http.Request, store *sessions.CookieStore) {
	localKey := []byte(os.Getenv("APP_TOKEN_KEY"))
	session, _ := store.Get(r, "settings")
	pending := jwt.MapClaims{}
	token, err := jwt.ParseWithClaims(r.Header.Get("Token"), pending, func(t *jwt.Token) (interface{}, error) {
		pending["theme"] = r.FormValue("theme")
		return localKey, nil
	}, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil || !token.Valid {
		return
	}
	claims, _ := token.Claims.(jwt.MapClaims)
	session.Values["theme"] = claims["theme"]
}
