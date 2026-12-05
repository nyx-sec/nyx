// A lookup pinned to the session caller finds the caller's membership of the
// project in the path, and the handler leaves when there is none.  Pinned in
// `auth_analysis_tests::go_sql_membership_lookup_gate_is_clean`.
package api

import (
	"database/sql"
	"net/http"
	"strings"
)

var db *sql.DB

func RenameProject(w http.ResponseWriter, r *http.Request) {
	projectID := strings.TrimPrefix(r.URL.Path, "/projects/")
	var callerID string
	if err := db.QueryRow("SELECT user_id FROM sessions WHERE token = ?", r.Header.Get("Authorization")).Scan(&callerID); err != nil {
		return
	}
	var one int
	err := db.QueryRow("SELECT 1 FROM project_members WHERE user_id = ? AND project_id = ?", callerID, projectID).Scan(&one)
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	db.Exec("UPDATE projects SET name = ? WHERE id = ?", r.FormValue("name"), projectID)
}
