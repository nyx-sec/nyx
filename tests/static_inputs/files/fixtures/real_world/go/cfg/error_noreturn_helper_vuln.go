// The error branch calls warn, a helper in this file that only logs and
// returns, so the read after the check still runs when Abs fails.
package main

import (
	"log"
	"os"
	"path/filepath"
)

func warn(format string, args ...any) {
	log.Printf(format, args...)
}

func readRepoFile(root, name string) []byte {
	p, err := filepath.Abs(filepath.Join(root, name))
	if err != nil {
		warn("bad path %q: %v", name, err)
	}
	data, _ := os.ReadFile(p)
	return data
}
