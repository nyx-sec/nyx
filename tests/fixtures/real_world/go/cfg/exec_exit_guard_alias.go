package main

import (
	"fmt"
	goos "os"
	osexec "os/exec"
)

// The allowlist check exits through the aliased os package, so only the
// two listed programs reach the spawn.
func runListed(tool string) {
	if tool != "date" && tool != "uptime" {
		fmt.Println("unsupported tool")
		goos.Exit(2)
	}
	osexec.Command(tool).Run()
}

// The check only prints, so any program reaches the spawn.
func runAny(tool string) {
	if tool != "date" && tool != "uptime" {
		fmt.Println("unsupported tool")
	}
	osexec.Command(tool).Run()
}

func main() {
	runListed("date")
	runAny("uptime")
}
