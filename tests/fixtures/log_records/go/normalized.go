package audit

import (
	"log"
	"net/http"
	"strings"
)

func normalized(r *http.Request) {
	value := strings.ReplaceAll(r.FormValue("label"), "\n", "")
	value = strings.ReplaceAll(value, "\r", "")
	log.Print(value)
}
