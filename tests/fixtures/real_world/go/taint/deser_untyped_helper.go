package main

import (
	"encoding/json"
	"io"
	"net/http"
)

func parseDocument(b []byte) (map[string]interface{}, error) {
	var doc map[string]interface{}
	err := json.Unmarshal(b, &doc)
	return doc, err
}

// The request body reaches an untyped decode inside a helper.
func handleHelper(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if _, err := parseDocument(body); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
