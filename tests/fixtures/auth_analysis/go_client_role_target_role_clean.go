// The role in the form is the one being granted to another user; the
// caller's own privilege comes from the server.  Pinned in
// `auth_analysis_tests::go_client_role_overwritten_and_target_role_are_clean`.
package api

import "net/http"

func GrantRole(w http.ResponseWriter, r *http.Request) {
	newRole := r.FormValue("role")
	if newRole == "admin" && !callerIsAdmin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func callerIsAdmin(r *http.Request) bool { return false }
