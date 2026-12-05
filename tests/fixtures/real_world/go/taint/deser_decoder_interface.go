package main

import (
	"encoding/xml"
	"net/http"
)

// A streaming decoder over the request body fills an interface{} value.
func handleDecoder(w http.ResponseWriter, r *http.Request) {
	dec := xml.NewDecoder(r.Body)
	var v interface{}
	if err := dec.Decode(&v); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
