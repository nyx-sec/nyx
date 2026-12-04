package main

import (
	"encoding/json"
	"net/http"
)

type CreateReq struct{ Name string }
type DeleteReq struct{ ID int }

// The interface holds a pointer to a request struct when the body is
// decoded, so encoding/json fills that struct and nothing else.
func handleOp(w http.ResponseWriter, r *http.Request) {
	var req interface{}
	if r.URL.Query().Get("op") == "create" {
		req = &CreateReq{}
	} else {
		req = &DeleteReq{}
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
