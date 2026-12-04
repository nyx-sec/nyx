package main

import (
	"encoding/json"
	"io"
	"net/http"
	"reflect"
)

type Event struct{ Name string }

var kinds = map[string]reflect.Type{"event": reflect.TypeOf(Event{})}

// The registry is read with a constant key, so the program fixes the type
// the request body is decoded into.
func handleEvent(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	obj := reflect.New(kinds["event"]).Interface()
	if err := json.Unmarshal(body, obj); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
