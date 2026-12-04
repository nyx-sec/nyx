package audit

import (
	"fmt"
	"net/http"
	"os"
)

func readOnlyLog(r *http.Request) {
	output, err := os.OpenFile("notes.log", os.O_APPEND, 0400)
	if err != nil { return }
	defer output.Close()
	fmt.Fprintln(output, r.FormValue("note"))
}
