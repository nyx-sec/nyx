package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

func restart(files []*os.File, dir string) (int, error) {
	self, err := os.Executable()
	if err != nil {
		return 0, err
	}
	argv0, err := exec.LookPath(self)
	if err != nil {
		return 0, err
	}
	all := append([]*os.File{os.Stdin, os.Stdout, os.Stderr}, files...)
	process, err := os.StartProcess(argv0, os.Args, &os.ProcAttr{
		Dir:   dir,
		Env:   os.Environ(),
		Files: all,
	})
	if err != nil {
		return 0, err
	}
	return process.Pid, nil
}

func reexec() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(self, os.Args, os.Environ())
}

func fork(attr *syscall.ProcAttr) (int, error) {
	self, err := os.Executable()
	if err != nil {
		return 0, err
	}
	resolved, err := filepath.EvalSymlinks(self)
	if err != nil {
		return 0, err
	}
	return syscall.ForkExec(resolved, os.Args, attr)
}

func child(attr *os.ProcAttr) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	_, err = os.StartProcess(self, []string{os.Args[0], "-child"}, attr)
	return err
}

func main() {
	if _, err := restart(nil, "/"); err != nil {
		panic(err)
	}
	if err := reexec(); err != nil {
		panic(err)
	}
	if _, err := fork(&syscall.ProcAttr{}); err != nil {
		panic(err)
	}
	if err := child(&os.ProcAttr{}); err != nil {
		panic(err)
	}
}
