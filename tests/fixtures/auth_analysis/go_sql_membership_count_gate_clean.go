// The membership count of the session caller for the project in the path is
// tested before the UPDATE.  Pinned in
// `auth_analysis_tests::go_sql_membership_count_gate_is_clean`.
package api

import (
	"database/sql"
	"net/http"
	"strings"
)

var db *sql.DB

func ArchiveProject(w http.ResponseWriter, r *http.Request) {
	projectID := strings.TrimPrefix(r.URL.Path, "/projects/")
	var callerID string
	if err := db.QueryRow("SELECT user_id FROM sessions WHERE token = ?", r.Header.Get("Authorization")).Scan(&callerID); err != nil {
		return
	}
	var memberships int
	db.QueryRow("SELECT COUNT(*) FROM project_members WHERE project_id = $1 AND user_id = $2", projectID, callerID).Scan(&memberships)
	if memberships == 0 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	db.Exec("UPDATE projects SET archived = 1 WHERE id = ?", projectID)
}
