// The same reset flow with the expiry read in the lookup SQL: only an
// unexpired token finds a row.  Pinned in
// `auth_analysis_tests::go_sql_reset_token_with_sql_expiry_is_clean`.
package api

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func ResetPasswordChecked(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	var userID int64
	err := db.QueryRow(
		"SELECT user_id FROM password_resets WHERE token = ? AND expires_at > NOW()",
		token,
	).Scan(&userID)
	if err != nil {
		http.Error(w, "invalid token", http.StatusBadRequest)
		return
	}
	db.Exec("UPDATE users SET password_hash = ? WHERE id = ?", hashPassword(r.FormValue("password")), userID)
	db.Exec("DELETE FROM password_resets WHERE token = ?", token)
	w.WriteHeader(http.StatusNoContent)
}
