// The test reads two headers; sending the role header alone gets through.
// Pinned in `auth_analysis_tests::go_client_role_two_headers_flags`.
package api

import (
	"database/sql"
	"net/http"
)

var jobsDB *sql.DB

func CancelAllJobs(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Tenant") != "" && r.Header.Get("X-Role") != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	jobsDB.Exec("DELETE FROM jobs")
	w.WriteHeader(http.StatusNoContent)
}
