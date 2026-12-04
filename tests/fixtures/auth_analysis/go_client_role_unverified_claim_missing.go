// The role claim comes from a token parsed without its signature, so the
// caller writes it.  Pinned in
// `auth_analysis_tests::go_client_role_unverified_claim_flags`.
package api

import (
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

func ExportAccounts(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	token, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	claims, _ := token.Claims.(jwt.MapClaims)
	role, _ := claims["role"].(string)
	if role != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Write([]byte("accounts"))
}
