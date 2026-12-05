package main

import (
	"os"
	"os/exec"
)

func main() {
	q := os.Getenv("QUERY_STRING")
	exec.Command("sh", "-c", "grep "+q+" /var/log/app.log").Run()
}
