package main

import (
	"encoding/gob"
	"os"
)

// gob creates whichever registered type the stream names for an
// interface-typed target.
func loadState(path string) interface{} {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var state interface{}
	gob.NewDecoder(f).Decode(&state)
	return state
}
