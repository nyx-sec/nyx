// The role is read from a cookie the browser sends, and only that branch
// answers with the report.  Pinned in
// `auth_analysis_tests::go_client_role_cookie_flags`.
package api

import (
	"encoding/json"
	"net/http"
)

func BillingReport(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("role")
	if err == nil && cookie.Value == "admin" {
		json.NewEncoder(w).Encode(map[string]int{"total": 42})
		return
	}
	w.WriteHeader(http.StatusForbidden)
}
