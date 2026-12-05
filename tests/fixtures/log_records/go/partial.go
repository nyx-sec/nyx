package audit

import (
	"log"
	"net/http"
	"strings"
)

func partial(r *http.Request) {
	value := strings.ReplaceAll(r.FormValue("label"), "\r", "")
	log.Print(value) // record
}
