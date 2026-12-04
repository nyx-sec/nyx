// A password-reset handler that trusts any stored reset token: the lookup
// reads no expiry, so an old token keeps working.  Pinned in
// `auth_analysis_tests::go_sql_reset_token_without_expiry_flags`.
package api

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func ResetPassword(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	var userID int64
	if err := db.QueryRow("SELECT user_id FROM password_resets WHERE token = ?", token).Scan(&userID); err != nil {
		http.Error(w, "invalid token", http.StatusBadRequest)
		return
	}
	db.Exec("UPDATE users SET password_hash = ? WHERE id = ?", hashPassword(r.FormValue("password")), userID)
	w.WriteHeader(http.StatusNoContent)
}
