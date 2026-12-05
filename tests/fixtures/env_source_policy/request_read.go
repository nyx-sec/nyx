package main

import (
	"os"
	"os/exec"
)

func runQuery() {
	query := os.Getenv("QUERY_STRING")
	exec.Command("sh", "-c", query).Run()
}
