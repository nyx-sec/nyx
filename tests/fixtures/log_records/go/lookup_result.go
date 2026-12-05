package audit

import (
	"log"
	"net/http"
)

type labelEntry struct{ Label string }

var labelCache = make(map[string]*labelEntry)

func createLabel(key string) *labelEntry {
	entry := labelCache[key]
	if entry == nil {
		entry = &labelEntry{Label: "pending"}
		labelCache[key] = entry
	}
	return entry
}

func findLabel(key string, create bool) *labelEntry {
	entry := labelCache[key]
	if entry == nil && create {
		entry = createLabel(key)
	}
	return entry
}

func showLabel(r *http.Request) {
	key := r.FormValue("id")
	entry := findLabel(key, true)
	log.Print(entry.Label)
}

func storeLabel(key, value string) *labelEntry {
	entry := labelCache[key]
	if entry == nil {
		entry = &labelEntry{Label: value}
		labelCache[key] = entry
	}
	return entry
}

func showNewLabel(r *http.Request) {
	entry := storeLabel("pending", r.FormValue("label"))
	log.Print(entry.Label) // record
}
