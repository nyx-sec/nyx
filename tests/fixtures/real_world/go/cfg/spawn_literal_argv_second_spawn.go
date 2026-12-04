package main

import "syscall"

const shell = "/bin/sh"

func both(script string) {
	e1, e2 := syscall.Exec(shell, []string{"sh", "-c", "date"}, nil), syscall.Exec(shell, []string{"sh", "-c", script}, nil)
	_, _ = e1, e2
}

func main() {
	both("uptime")
}
