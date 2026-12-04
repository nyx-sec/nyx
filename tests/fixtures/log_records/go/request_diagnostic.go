package audit

import (
	"fmt"
	"net/http"
	"os"
)

func requestDiagnostic(r *http.Request) {
	fmt.Fprintln(os.Stderr, r.URL.Query().Get("label")) // record
}
