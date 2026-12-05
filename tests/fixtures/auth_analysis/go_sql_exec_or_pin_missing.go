// The caller's id fills a bind of the DELETE, but `OR` lets the row id alone
// pick the row, so any note can be deleted.  Pinned in
// `auth_analysis_tests::go_sql_actor_bind_under_or_flags`.
package api

import (
	"database/sql"
	"net/http"
	"strings"
)

var db *sql.DB

func DeleteNote(w http.ResponseWriter, r *http.Request) {
	var userID int64
	if err := db.QueryRow("SELECT user_id FROM sessions WHERE token = $1", r.Header.Get("Authorization")).Scan(&userID); err != nil {
		return
	}
	noteID := strings.TrimPrefix(r.URL.Path, "/notes/")
	db.Exec("DELETE FROM notes WHERE id = $1 OR owner_id = $2", noteID, userID)
}
