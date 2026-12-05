package audit

import (
	"log"
	"net/http"
)

func mixed(r *http.Request) {
	name := r.FormValue("label")
	log.Printf("old=%q new=%s", name, name) // record
}
