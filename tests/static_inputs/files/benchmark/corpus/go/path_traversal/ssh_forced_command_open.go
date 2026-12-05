package main

import (
	"io"
	"os"
	"path/filepath"
)

// OpenSSH forced command: SSH_ORIGINAL_COMMAND is what the client asked for.
func main() {
	name := os.Getenv("SSH_ORIGINAL_COMMAND")
	f, err := os.Open(filepath.Join("/srv/backups", name))
	if err != nil {
		return
	}
	defer f.Close()
	io.Copy(os.Stdout, f)
}
