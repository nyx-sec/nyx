package audit

import (
	"log"
	"net/http"
	"strings"
)

func replacement(r *http.Request) {
	value := strings.ReplaceAll(r.FormValue("label"), "\r", "")
	value = r.FormValue("replacement")
	value = strings.ReplaceAll(value, "\n", "")
	log.Println(value) // record
}
