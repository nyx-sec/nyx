package audit

import (
	"fmt"
	"net/http"
	"os"
)

func appendRecord(r *http.Request) {
	f, err := os.OpenFile("audit.log", os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil { return }
	defer f.Close()
	fmt.Fprintf(f, "name=%s", r.PostFormValue("alias")) // record
}
