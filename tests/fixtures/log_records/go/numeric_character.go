package audit

import (
	"log"
	"net/http"
	"strconv"
)

func character(r *http.Request) {
	value, err := strconv.Atoi(r.FormValue("index"))
	if err != nil { return }
	log.Printf("index=%c", value) // record
}
