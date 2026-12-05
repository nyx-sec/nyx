// The header role is only checked for its form, which says nothing about
// who sent it.  Pinned in `auth_analysis_tests::go_client_role_two_headers_flags`.
package api

import (
	"database/sql"
	"net/http"
)

var ledgerDB *sql.DB

func knownRoleName(role string) bool { return role == "admin" || role == "member" }

func ExportLedger(w http.ResponseWriter, r *http.Request) {
	role := r.Header.Get("X-Role")
	if !knownRoleName(role) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if role != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	ledgerDB.Exec("DELETE FROM ledger_export")
	w.WriteHeader(http.StatusNoContent)
}
