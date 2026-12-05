// Middleware that admits whoever sends `X-Admin: true` to the handler it
// wraps.  Pinned in `auth_analysis_tests::go_client_role_middleware_flags`.
package api

import "net/http"

func RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Admin") != "true" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
