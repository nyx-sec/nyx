// Behind an authenticating proxy the group header is set by the proxy after
// sign-in, so the deployment decides it.  Pinned in
// `auth_analysis_tests::go_client_role_proxy_and_flag_are_clean`.
package api

import "net/http"

func RotateKeys(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Remote-Groups") != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
