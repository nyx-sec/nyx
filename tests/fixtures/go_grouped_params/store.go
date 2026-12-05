package main

import (
	"net/http"
	"os"
)

type Store struct{}

func (s *Store) open(label, path string, mode int) ([]byte, error) {
	_ = label
	_ = mode
	return os.ReadFile(path)
}

// VULNERABLE: the query value reaches the grouped `path` formal.
func (s *Store) serve(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query().Get("p")
	data, _ := s.open("export", p, 0)
	_ = data
}
