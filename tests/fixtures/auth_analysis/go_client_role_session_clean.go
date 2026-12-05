// Safe twin of go_client_role_header_missing.go: the role is read from the
// users row of the signed-in caller.  Pinned in
// `auth_analysis_tests::go_client_role_server_side_origins_are_clean`.
package api

import (
	"database/sql"
	"net/http"
)

var store *sql.DB

func PurgeSessions(w http.ResponseWriter, r *http.Request) {
	var role string
	err := store.QueryRow(
		"SELECT u.role FROM users u JOIN sessions s ON s.user_id = u.id WHERE s.token = ?",
		r.Header.Get("X-Session-Token"),
	).Scan(&role)
	if err != nil || role != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	store.Exec("DELETE FROM sessions")
	w.WriteHeader(http.StatusNoContent)
}
