package audit

import (
	"log"
	"net/http"
)

func quoted(r *http.Request) {
	name := r.FormValue("label")
	log.Printf("label=%q", name)
}
