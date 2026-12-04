// A same-file wrapper that only calls the handler it is given after a
// session role check.  The inline handler passed to it runs behind that
// check.  Pinned in `auth_analysis_tests::go_sql_admin_wrapper_closure_is_clean`.
package api

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func withAdminSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var role string
		token := r.Header.Get("Authorization")
		err := db.QueryRow(
			"SELECT u.role FROM users u JOIN sessions s ON s.user_id = u.id WHERE s.token = ?",
			token,
		).Scan(&role)
		if err != nil || role != "admin" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func PurgeAccount(w http.ResponseWriter, r *http.Request) {
	handler := withAdminSession(func(w http.ResponseWriter, r *http.Request) {
		accountID := r.URL.Query().Get("account_id")
		db.Exec("DELETE FROM accounts WHERE id = ?", accountID)
		w.WriteHeader(http.StatusNoContent)
	})
	handler(w, r)
}
