package audit

import (
	"errors"
	"log"
	"net/http"
)

func dataAndStatus(text string) (string, error) { return text, errors.New("missing") }
func countAndError(text string) (int, error)    { return 0, errors.New(text) }

func showPair(r *http.Request) {
	_, status := dataAndStatus(r.FormValue("note"))
	log.Printf("status=%v", status)
	msg, _ := dataAndStatus(r.FormValue("note"))
	log.Print(msg) // record
	_, err := countAndError(r.FormValue("explanation"))
	log.Printf("error=%v", err) // record
}

func changeError(r *http.Request) {
	_, err := dataAndStatus(r.FormValue("note"))
	err = errors.New(r.FormValue("other"))
	log.Print(err) // record
}

type statedError string

func (e statedError) Error() string { return string(e) }
func showError(r *http.Request) {
	log.Printf("status=%v", statedError(r.FormValue("message"))) // record
}
