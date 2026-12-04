package main

import (
	"encoding/json"
	"net/http"
)

// The chained decoder reads the request body straight into an any value.
func handleChained(w http.ResponseWriter, r *http.Request) {
	var payload any
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
