// database/sql handler that deletes a row picked by the request path with a
// literal DELETE statement and no owner pin.  The SQL verb, not the method
// name `Exec`, makes it a mutation.  Pinned in
// `auth_analysis_tests::go_sql_exec_delete_by_request_id_flags`.
package api

import (
	"database/sql"
	"net/http"
	"strings"
)

var db *sql.DB

func DeleteNote(w http.ResponseWriter, r *http.Request) {
	noteID := strings.TrimPrefix(r.URL.Path, "/notes/")
	if _, err := db.Exec("DELETE FROM notes WHERE id = $1", noteID); err != nil {
		http.Error(w, "failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
