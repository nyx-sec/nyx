package main

import (
	"encoding/json"
	"io"
	"net/http"
	"reflect"
)

type User struct{ Name string }
type Job struct{ Command string }

var kinds = map[string]reflect.Type{
	"user": reflect.TypeOf(User{}),
	"job":  reflect.TypeOf(Job{}),
}

// The query string picks which registered type the body is decoded into.
func handleKind(w http.ResponseWriter, r *http.Request) {
	t, ok := kinds[r.URL.Query().Get("kind")]
	if !ok {
		http.Error(w, "unknown kind", http.StatusBadRequest)
		return
	}
	obj := reflect.New(t).Interface()
	body, _ := io.ReadAll(r.Body)
	json.Unmarshal(body, obj)
	w.WriteHeader(http.StatusNoContent)
}
