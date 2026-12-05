package main

import (
	"os"
	"syscall"
)

func closureWrite(prog string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	pick := func() { self = prog }
	pick()
	return syscall.Exec(self, os.Args, os.Environ())
}

func pointerWrite(prog string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	p := &self
	*p = prog
	return syscall.Exec(self, os.Args, os.Environ())
}

func shadowed(prog string) error {
	self := prog
	if self, err := os.Executable(); err != nil {
		return err
	} else {
		_ = self
	}
	return syscall.Exec(self, os.Args, os.Environ())
}

func main() {
	_ = closureWrite("/usr/local/bin/next")
	_ = pointerWrite("/usr/local/bin/next")
	_ = shadowed("/usr/local/bin/next")
}
