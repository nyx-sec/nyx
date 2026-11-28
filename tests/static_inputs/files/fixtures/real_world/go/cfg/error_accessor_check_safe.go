package main

import (
	"bufio"
	"log"
	"net/http"
	"os/exec"
	"strings"
)

// The scanner's error is read through its Err() accessor; the branch returns.
func handler(w http.ResponseWriter, r *http.Request) {
	scanner := bufio.NewScanner(r.Body)
	var lines []string
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	if scanner.Err() != nil {
		log.Printf("read failed")
		return
	}
	exec.Command("sh", "-c", strings.Join(lines, ";")).Run()
}
