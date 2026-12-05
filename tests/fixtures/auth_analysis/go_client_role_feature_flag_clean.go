// A query flag that names no privilege is a feature switch, not a role.
// Pinned in `auth_analysis_tests::go_client_role_proxy_and_flag_are_clean`.
package api

import "net/http"

func PreviewPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("preview") != "true" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Write([]byte("preview"))
}
