package main

import (
	"os"
	"os/exec"
	"syscall"
)

func switchTo(prog string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if len(os.Args) > 2 {
		self = prog
	}
	return syscall.Exec(self, os.Args, os.Environ())
}

func again(extra string, attr *os.ProcAttr) error {
	argv0, err := exec.LookPath(os.Args[0])
	if err != nil {
		return err
	}
	argv := append(os.Args, extra)
	_, err = os.StartProcess(argv0, argv, attr)
	return err
}

func main() {
	if err := switchTo("/usr/local/bin/next"); err != nil {
		panic(err)
	}
	if err := again("-v", &os.ProcAttr{}); err != nil {
		panic(err)
	}
}
