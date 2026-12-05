// The header picks one of the caller's roles, and the server checks that
// the caller holds it before the role decides anything.  Pinned in
// `auth_analysis_tests::go_client_role_settled_by_server_is_clean`.
package api

import (
	"database/sql"
	"net/http"
)

var grantsDB *sql.DB

func sessionUserID(r *http.Request) (string, bool) { return "", false }

func userHasRole(uid, role string) bool { return false }

func RebuildIndex(w http.ResponseWriter, r *http.Request) {
	uid, ok := sessionUserID(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	role := r.Header.Get("X-Act-As-Role")
	if !userHasRole(uid, role) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if role != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	grantsDB.Exec("REINDEX")
	w.WriteHeader(http.StatusNoContent)
}
