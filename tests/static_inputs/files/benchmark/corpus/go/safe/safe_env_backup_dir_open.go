package main

import (
	"io"
	"os"
	"path/filepath"
)

// The backup directory is operator configuration.
func main() {
	dir := os.Getenv("BACKUP_DIR")
	f, err := os.Open(filepath.Join(dir, "manifest"))
	if err != nil {
		return
	}
	defer f.Close()
	io.Copy(os.Stdout, f)
}
