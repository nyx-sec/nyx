// An admin-only action: the caller's role is read through the session and
// every other role leaves the handler before the UPDATE runs.  Pinned in
// `auth_analysis_tests::go_sql_session_role_guard_is_clean`.
package api

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func LockAccount(w http.ResponseWriter, r *http.Request) {
	token := r.Header.Get("Authorization")
	var role string
	err := db.QueryRow(
		"SELECT u.role FROM users u JOIN sessions s ON s.user_id = u.id WHERE s.token = ?",
		token,
	).Scan(&role)
	if err != nil || role != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	accountID := r.URL.Query().Get("account_id")
	db.Exec("UPDATE accounts SET locked = 1 WHERE id = ?", accountID)
	w.WriteHeader(http.StatusNoContent)
}
