package audit

import (
	"log"
	"net/http"
)

func direct(r *http.Request) {
	log.Println(r.FormValue("label")) // record
}
