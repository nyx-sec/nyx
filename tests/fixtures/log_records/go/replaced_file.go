package audit

import (
	"fmt"
	"net/http"
	"os"
)

func replacedFile(r *http.Request, dest *os.File) {
	f, err := os.OpenFile("audit.log", os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil { return }
	defer f.Close()
	f = dest
	fmt.Fprintln(f, r.FormValue("alias"))
}
