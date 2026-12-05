// The header value is replaced by the caller's stored role before the
// check, so the request no longer decides.  Pinned in
// `auth_analysis_tests::go_client_role_overwritten_and_target_role_are_clean`.
package api

import (
	"database/sql"
	"net/http"
)

var rolesDB *sql.DB

func ArchiveProject(w http.ResponseWriter, r *http.Request) {
	role := r.Header.Get("X-Requested-Role")
	err := rolesDB.QueryRow("SELECT role FROM users WHERE id = ?", r.Header.Get("X-User")).Scan(&role)
	if err != nil || role != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
