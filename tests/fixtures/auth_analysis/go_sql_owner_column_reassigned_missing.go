// The owner column is scanned from the board row, then overwritten with a
// value from the form, so the guard compares the caller with what the
// request sent and the DELETE is not limited to the owner.  Pinned in
// `auth_analysis_tests::go_sql_owner_column_overwritten_flags`.
package api

import (
	"database/sql"
	"net/http"
	"strings"
)

var db *sql.DB

func DeleteBoard(w http.ResponseWriter, r *http.Request) {
	boardID := strings.TrimPrefix(r.URL.Path, "/boards/")
	var callerID string
	if err := db.QueryRow("SELECT user_id FROM sessions WHERE token = ?", r.Header.Get("Authorization")).Scan(&callerID); err != nil {
		return
	}
	var ownerID string
	db.QueryRow("SELECT owner_id FROM boards WHERE id = ?", boardID).Scan(&ownerID)
	ownerID = r.FormValue("owner")
	if ownerID != callerID {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	db.Exec("DELETE FROM boards WHERE id = ?", boardID)
}
