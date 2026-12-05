// The operator switches the admin API on through the environment and gives
// the node its role there.  Neither is request data.  Pinned in
// `auth_analysis_tests::go_client_role_settled_by_server_is_clean`.
package api

import (
	"database/sql"
	"net/http"
	"os"
)

var auditDB *sql.DB

func PurgeAuditTrail(w http.ResponseWriter, r *http.Request) {
	if os.Getenv("ENABLE_ADMIN_API") != "true" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	auditDB.Exec("DELETE FROM audit_trail")
	w.WriteHeader(http.StatusNoContent)
}

func VacuumNode(w http.ResponseWriter, r *http.Request) {
	nodeRole := os.Getenv("NODE_ROLE")
	if nodeRole != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	auditDB.Exec("VACUUM")
	w.WriteHeader(http.StatusNoContent)
}
