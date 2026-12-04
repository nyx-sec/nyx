package audit

import (
	"log"
	"net/http"
)

func statusText(string) string { return "ready" }

func writeStatus(r *http.Request) {
	code := statusText(r.FormValue("status"))
	log.Printf("%s", code)
}
