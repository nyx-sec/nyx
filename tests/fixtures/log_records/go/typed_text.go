package audit

import (
	"log"
	"net/http"
)

func writeQuoted(text string) { log.Printf("%q", text) }

func textStatus(r *http.Request) {
	writeQuoted(r.FormValue("note"))
}
