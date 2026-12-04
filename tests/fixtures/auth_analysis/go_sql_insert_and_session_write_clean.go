// An INSERT picks no existing row, and an UPDATE that finds the session by
// the credential the client sent can only touch the caller's own session.
// Neither has an owner to check.  Pinned in
// `auth_analysis_tests::go_sql_insert_and_session_keyed_write_are_clean`.
package api

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func RecordVisit(w http.ResponseWriter, r *http.Request) {
	sessionID := r.Header.Get("X-Session-ID")
	pageID := r.URL.Query().Get("page_id")
	db.Exec("INSERT INTO page_visits (page_id, visited_at) VALUES (?, NOW())", pageID)
	db.Exec("UPDATE sessions SET last_page_id = ? WHERE id = ?", pageID, sessionID)
	w.WriteHeader(http.StatusNoContent)
}
