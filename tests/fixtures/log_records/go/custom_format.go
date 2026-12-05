package audit

import (
	"fmt"
	"log"
	"net/http"
)

type recordText string

func (v recordText) Format(state fmt.State, verb rune) {
	state.Write([]byte(v))
}

func customFormat(r *http.Request) {
	value := recordText(r.FormValue("label"))
	log.Printf("type=%T", value)
	log.Printf("type=%[1]T value=%[1]q", value) // record
	log.Printf("value=%q", value) // record
}
