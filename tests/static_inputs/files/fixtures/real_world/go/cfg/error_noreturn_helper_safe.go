// The error branch calls fail, a helper in this file that exits the
// process on every path, so the read after the check never runs when
// Abs fails.
package main

import (
	"log"
	"os"
	"path/filepath"
)

func fail(format string, args ...any) {
	log.Printf(format, args...)
	os.Exit(1)
}

func readRepoFile(root, name string) []byte {
	p, err := filepath.Abs(filepath.Join(root, name))
	if err != nil {
		fail("bad path %q: %v", name, err)
	}
	data, _ := os.ReadFile(p)
	return data
}
