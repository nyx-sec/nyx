// The handler declares its own `withAdminSession` that passes the handler
// through unchanged, so the inline handler runs for every caller even though
// the file also has an admin-only wrapper of that name.  Pinned in
// `auth_analysis_tests::go_sql_shadowed_admin_wrapper_flags`.
package api

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func withAdminSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var role string
		err := db.QueryRow(
			"SELECT u.role FROM users u JOIN sessions s ON s.user_id = u.id WHERE s.token = ?",
			r.Header.Get("Authorization"),
		).Scan(&role)
		if err != nil || role != "admin" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func ArchiveTeam(w http.ResponseWriter, r *http.Request) {
	withAdminSession := func(h http.HandlerFunc) http.HandlerFunc { return h }
	handler := withAdminSession(func(w http.ResponseWriter, r *http.Request) {
		teamID := r.URL.Query().Get("team_id")
		db.Exec("DELETE FROM teams WHERE id = ?", teamID)
	})
	handler(w, r)
}
