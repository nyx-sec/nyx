// The wrapper checks the role before one call of the handler but also hands
// the handler to a second route without the check, so the inline handler is
// not admin-only.  Pinned in
// `auth_analysis_tests::go_sql_leaking_admin_wrapper_flags`.
package api

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func withRoleCheck(mux *http.ServeMux, next http.HandlerFunc) http.HandlerFunc {
	mux.HandleFunc("/preview", next)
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

func DropInvoice(mux *http.ServeMux, w http.ResponseWriter, r *http.Request) {
	handler := withRoleCheck(mux, func(w http.ResponseWriter, r *http.Request) {
		invoiceID := r.URL.Query().Get("invoice_id")
		db.Exec("DELETE FROM invoices WHERE id = ?", invoiceID)
	})
	handler(w, r)
}
