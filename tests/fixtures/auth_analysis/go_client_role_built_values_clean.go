// Safe twin of go_client_role_query_alias_missing.go: the values are built
// by the handler, not read from the request.  Pinned in
// `auth_analysis_tests::go_client_role_query_alias_flags`.
package api

import (
	"database/sql"
	"net/http"
	"net/url"
)

var hooksDB *sql.DB

func ReplayWebhooks(w http.ResponseWriter, r *http.Request) {
	q := url.Values{}
	q.Set("admin", "true")
	if q.Get("admin") != "true" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	hooksDB.Exec("DELETE FROM webhook_log")
	w.WriteHeader(http.StatusNoContent)
}
