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
	self, err := os.Executable()
	if err != nil {
		return err
	}
	argv := append(os.Args, extra)
	_, err = os.StartProcess(self, argv, attr)
	return err
}

func restart(files []*os.File, dir string) (int, error) {
	argv0, err := exec.LookPath(os.Args[0])
	if err != nil {
		return 0, err
	}
	process, err := os.StartProcess(argv0, os.Args, &os.ProcAttr{Dir: dir, Files: files})
	if err != nil {
		return 0, err
	}
	return process.Pid, nil
}

func main() {
	if err := switchTo("/usr/local/bin/next"); err != nil {
		panic(err)
	}
	if err := again("-v", &os.ProcAttr{}); err != nil {
		panic(err)
	}
	if _, err := restart(nil, "/"); err != nil {
		panic(err)
	}
}
