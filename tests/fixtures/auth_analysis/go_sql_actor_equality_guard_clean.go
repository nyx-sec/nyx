// The path names a user, and the handler leaves unless that user is the
// caller read from the session table.  The UPDATE after the guard can only
// reach the caller's own row.  Pinned in
// `auth_analysis_tests::go_sql_actor_equality_guard_is_clean`.
package api

import (
	"database/sql"
	"net/http"
	"strings"
)

var db *sql.DB

func UpdateSignature(w http.ResponseWriter, r *http.Request) {
	profileID := strings.TrimPrefix(r.URL.Path, "/profiles/")
	var callerID string
	err := db.QueryRow("SELECT user_id FROM sessions WHERE token = ?", r.Header.Get("Authorization")).Scan(&callerID)
	if err != nil || callerID != profileID {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	db.Exec("UPDATE users SET signature = ? WHERE id = ?", r.FormValue("signature"), profileID)
}
