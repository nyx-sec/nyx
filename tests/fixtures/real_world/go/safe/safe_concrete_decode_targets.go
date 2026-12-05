package main

import (
	"encoding/gob"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"reflect"
)

type Order struct {
	ID    int
	Items []string
}

type Session struct {
	UserID int
	Role   string
}

// Request data decoded into types the program declares.
func handleOrder(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var o Order
	if err := json.Unmarshal(body, &o); err != nil {
		return
	}
	var batch []Order
	json.NewDecoder(r.Body).Decode(&batch)
	fixed := reflect.New(reflect.TypeOf(Order{})).Interface()
	json.Unmarshal(body, fixed)
	w.WriteHeader(http.StatusNoContent)
}

// The caller owns the target type of a decode helper.
func decodeJSON(r *http.Request, v interface{}) error {
	return json.NewDecoder(r.Body).Decode(v)
}

func loadSession(path string) Session {
	var s Session
	f, err := os.Open(path)
	if err != nil {
		return s
	}
	defer f.Close()
	dec := gob.NewDecoder(f)
	dec.Decode(&s)
	return s
}
