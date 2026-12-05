package main

import (
	"encoding/hex"
	"fmt"
	"math/rand"
	"net/http"
	"time"
)

const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

func randomString(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rand.Intn(len(alphabet))]
	}
	return string(b)
}

func login(w http.ResponseWriter, r *http.Request) {
	sid := randomString(32)
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, HttpOnly: true})
}

var rng = rand.New(rand.NewSource(time.Now().UnixNano()))

func requestReset(w http.ResponseWriter, r *http.Request) {
	resetToken := fmt.Sprintf("%016x", rng.Int63())
	db.Exec("UPDATE users SET reset_token = ? WHERE email = ?", resetToken, r.FormValue("email"))
}

func newSalt() string {
	buf := make([]byte, 16)
	rand.Read(buf)
	return hex.EncodeToString(buf)
}

func register(password string) {
	salt := newSalt()
	db.Exec("INSERT INTO users (password_hash, salt) VALUES (?, ?)", hash(password, salt), salt)
}
