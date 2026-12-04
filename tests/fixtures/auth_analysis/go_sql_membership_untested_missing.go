// The membership lookup runs, but its error is overwritten by the body read
// before the test, so nothing stops a caller outside the project.  Pinned in
// `auth_analysis_tests::go_sql_untested_membership_lookup_flags`.
package api

import (
	"database/sql"
	"io"
	"net/http"
	"strings"
)

var db *sql.DB

func RetitleProject(w http.ResponseWriter, r *http.Request) {
	projectID := strings.TrimPrefix(r.URL.Path, "/projects/")
	var callerID string
	if err := db.QueryRow("SELECT user_id FROM sessions WHERE token = ?", r.Header.Get("Authorization")).Scan(&callerID); err != nil {
		return
	}
	var one int
	err := db.QueryRow("SELECT 1 FROM project_members WHERE user_id = ? AND project_id = ?", callerID, projectID).Scan(&one)
	title, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	db.Exec("UPDATE projects SET title = ? WHERE id = ?", string(title), projectID)
}
