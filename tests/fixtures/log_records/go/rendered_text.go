package audit

import (
	"log"
	"net/http"
)

func renderText(r *http.Request) {
	text := r.FormValue("note")
	log.Printf("%[1]q", text)
	log.Printf("%x", text)
	log.Printf("%[1]q and %[1]s", text) // record
	log.Printf("characters=%d", len(text))
}
