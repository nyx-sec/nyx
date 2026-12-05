package audit

import (
	"io"
	"log"
	"net/http"
	"os"
)

func discarded(r *http.Request) {
	output := log.New(io.Discard, "", 0)
	output.Print(r.FormValue("note"))
	output.Print(r.FormValue("second"))
}

func redirected(r *http.Request) {
	output := log.New(io.Discard, "", 0)
	output.SetOutput(os.Stderr)
	output.Print(r.FormValue("note")) // record
}

func muted(r *http.Request) {
	output := log.New(os.Stderr, "", 0)
	output.SetOutput(io.Discard)
	output.Print(r.FormValue("note"))
}
