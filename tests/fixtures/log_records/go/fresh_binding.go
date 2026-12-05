package audit

import (
	"log"
	"net/http"
)

func keepValue(text string) string { return text }

func scopedLabel(r *http.Request, fast bool) {
	path := keepValue("app.log")
	if fast {
		label := path
		log.Print(label)
	}
	if !fast {
		label := keepValue(r.FormValue("comment"))
		log.Print(label) // record
	}
	log.Print(path)
}

func replacedPointer(r *http.Request) {
	path := keepValue("app.log")
	p := &path
	*p = keepValue(r.FormValue("comment"))
	log.Print(path) // record
}
