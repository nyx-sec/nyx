package audit

import (
	"fmt"
	"net/http"
	"os"
)

func otherFile(r *http.Request) {
	f, err := os.OpenFile("selection.txt", os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil { return }
	fmt.Fprintln(f, r.FormValue("alias"))
}
