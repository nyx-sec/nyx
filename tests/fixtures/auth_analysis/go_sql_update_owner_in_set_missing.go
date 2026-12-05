// The session caller is written into the row by SET, but the row itself is
// chosen only by the request id, so another user's project is reassigned.
// Pinned in `auth_analysis_tests::go_sql_update_actor_in_set_only_flags`.
package api

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func ClaimProject(w http.ResponseWriter, r *http.Request) {
	token := r.Header.Get("Authorization")
	var userID int64
	if err := db.QueryRow("SELECT user_id FROM sessions WHERE token = ?", token).Scan(&userID); err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	projectID := r.URL.Query().Get("project_id")
	db.Exec("UPDATE projects SET owner_id = ? WHERE id = ?", userID, projectID)
	w.WriteHeader(http.StatusNoContent)
}
