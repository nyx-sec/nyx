// The stored admin bit decides; the header only asks the admin to confirm.
// Pinned in `auth_analysis_tests::go_client_role_settled_by_server_is_clean`.
package api

import (
	"database/sql"
	"net/http"
)

var tenantsDB *sql.DB

type member struct{ IsAdmin bool }

func signedInMember(r *http.Request) *member { return nil }

func DropTenants(w http.ResponseWriter, r *http.Request) {
	m := signedInMember(r)
	if m == nil || !m.IsAdmin {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Header.Get("X-Confirm-Admin") != "true" {
		http.Error(w, "confirm first", http.StatusForbidden)
		return
	}
	tenantsDB.Exec("DELETE FROM tenants")
	w.WriteHeader(http.StatusNoContent)
}
