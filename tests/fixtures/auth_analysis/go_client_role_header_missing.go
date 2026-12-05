// The role comes from a request header, so any caller who sends
// `X-Account-Role: admin` passes the check.  Pinned in
// `auth_analysis_tests::go_client_role_header_flags`.
package api

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func PurgeAuditLog(w http.ResponseWriter, r *http.Request) {
	role := r.Header.Get("X-Account-Role")
	if role != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	db.Exec("DELETE FROM audit_log")
	w.WriteHeader(http.StatusNoContent)
}
