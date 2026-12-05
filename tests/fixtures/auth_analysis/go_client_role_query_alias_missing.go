// The query is copied to a local before the admin flag is read from it.
// Pinned in `auth_analysis_tests::go_client_role_query_alias_flags`.
package api

import (
	"database/sql"
	"net/http"
)

var backupsDB *sql.DB

func PruneBackups(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("admin") != "true" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	backupsDB.Exec("DELETE FROM backups")
	w.WriteHeader(http.StatusNoContent)
}
