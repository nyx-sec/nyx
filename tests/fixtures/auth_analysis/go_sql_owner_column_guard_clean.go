// The owner column of the board named in the path is compared with the
// session caller before the DELETE, so only the owner gets past the guard.
// Pinned in `auth_analysis_tests::go_sql_owner_column_guard_covers_delete`.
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
	if err := db.QueryRow("SELECT owner_id FROM boards WHERE id = ?", boardID).Scan(&ownerID); err != nil {
		return
	}
	if ownerID != callerID {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	db.Exec("DELETE FROM boards WHERE id = ?", boardID)
}
