package audit

import (
	"fmt"
	"log"
	"net/http"
	"time"
)

func writeTimedRecord(r *http.Request) {
	note := r.FormValue("note")
	fmt.Fprintf(log.Writer(), "%s | %s", time.Now().Format(time.Kitchen), note) // record
}
