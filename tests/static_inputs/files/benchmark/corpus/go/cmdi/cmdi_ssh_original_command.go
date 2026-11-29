package main

import (
	"os"
	"os/exec"
)

// OpenSSH forced command: SSH_ORIGINAL_COMMAND is what the client asked to run.
func main() {
	requested := os.Getenv("SSH_ORIGINAL_COMMAND")
	cmd := exec.Command("sh", "-c", "backup-tool "+requested)
	cmd.Stdout = os.Stdout
	_ = cmd.Run()
}
