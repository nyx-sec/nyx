// Every listed role passes, so the test checks the input, not a privilege.
// Pinned in `auth_analysis_tests::go_client_role_overwritten_and_target_role_are_clean`.
package api

import "net/http"

func JoinChannel(w http.ResponseWriter, r *http.Request) {
	role := r.FormValue("role")
	if role != "admin" && role != "member" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
