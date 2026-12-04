// The caller is read from the session table by the token the request
// carries, then the DELETE pins the row to that caller with a second bind.
// Pinned in `auth_analysis_tests::go_sql_exec_owner_pinned_by_session_actor_is_clean`.
package api

import (
	"database/sql"
	"net/http"
	"strings"
)

var db *sql.DB

func DeleteOwnNote(w http.ResponseWriter, r *http.Request) {
	token := r.Header.Get("Authorization")
	var userID int64
	if err := db.QueryRow("SELECT user_id FROM sessions WHERE token = $1", token).Scan(&userID); err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	noteID := strings.TrimPrefix(r.URL.Path, "/notes/")
	if _, err := db.Exec("DELETE FROM notes WHERE id = $1 AND owner_id = $2", noteID, userID); err != nil {
		http.Error(w, "failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
