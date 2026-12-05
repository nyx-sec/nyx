package audit

import (
	"log"
	"net/http"
	"strings"
)

func mapped(r *http.Request) {
	clean := strings.Map(func(ch rune) rune {
		if ch == '\r' || ch == '\n' { return '-' }
		return ch
	}, r.FormValue("label"))
	log.Println(clean)
}
