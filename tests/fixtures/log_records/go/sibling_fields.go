package audit

import (
	"log"
	"net/http"
	"strconv"
)

type entryFields struct{ Raw, Encoded string }

func siblingFields(r *http.Request) {
	raw := r.FormValue("name")
	var row entryFields
	row.Raw = raw
	row.Encoded = strconv.Quote(raw)
	log.Print(row.Raw) // record
	log.Print(row.Encoded)
	log.Print(row) // record
	row.Raw = strconv.Quote(raw)
	log.Print(row)
}

func recordAndReturn(value string) string {
	log.Print(value)
	return value
}

func quotedLocalCall(r *http.Request) {
	raw := r.FormValue("name")
	encoded := strconv.Quote(recordAndReturn(raw)) // record
	log.Print(encoded)
}
