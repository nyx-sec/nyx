package audit

import (
	"errors"
	"log"
	"net/http"
	"strconv"
)

func parseStatus(r *http.Request) {
	_, err := strconv.Atoi(r.FormValue("sequence"))
	if err != nil {
		log.Print(err)
	}
}

func changedStatus(r *http.Request) {
	_, err := strconv.Atoi(r.FormValue("sequence"))
	if err != nil {
		err = errors.New(r.FormValue("reason"))
		log.Print(err) // record
	}
}
