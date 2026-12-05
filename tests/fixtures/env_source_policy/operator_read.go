package main

import (
	"os"
	"os/exec"
)

func runTool() {
	tool := os.Getenv("APP_TOOL")
	exec.Command("sh", "-c", tool).Run()
}
