package main

import (
	"encoding/json"
	"io"
	"net/http"
)

// The request body is decoded into a map of interface{} values, so the
// handler receives whatever structure the client sent.
func handleUntyped(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var doc map[string]interface{}
	if err := json.Unmarshal(body, &doc); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
