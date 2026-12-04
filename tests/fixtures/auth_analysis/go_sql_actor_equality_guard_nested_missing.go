// The same equality guard, but only on the PUT branch: a POST skips it and
// still runs the UPDATE for any user in the path.  Pinned in
// `auth_analysis_tests::go_sql_nested_actor_equality_guard_flags`.
package api

import (
	"database/sql"
	"net/http"
	"strings"
)

var db *sql.DB

func UpdateTimezone(w http.ResponseWriter, r *http.Request) {
	profileID := strings.TrimPrefix(r.URL.Path, "/profiles/")
	var callerID string
	if err := db.QueryRow("SELECT user_id FROM sessions WHERE token = ?", r.Header.Get("Authorization")).Scan(&callerID); err != nil {
		return
	}
	if r.Method == http.MethodPut {
		if callerID != profileID {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
	}
	db.Exec("UPDATE users SET timezone = ? WHERE id = ?", r.FormValue("tz"), profileID)
}
