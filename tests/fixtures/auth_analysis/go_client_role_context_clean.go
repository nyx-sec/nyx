// The role was put in the request context by server middleware, which the
// client cannot write.  Pinned in
// `auth_analysis_tests::go_client_role_server_side_origins_are_clean`.
package api

import "net/http"

type roleKey struct{}

func DeleteTenant(w http.ResponseWriter, r *http.Request) {
	role, _ := r.Context().Value(roleKey{}).(string)
	if role != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
