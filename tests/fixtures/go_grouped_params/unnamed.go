package main

import (
	"context"
	"os/exec"
)

var reindexTool string

func configureReindex(path string) {
	reindexTool = path
}

type reindexJob struct{}

// SAFE: both formals are unnamed, so no caller value reaches the command.
func (reindexJob) Run(context.Context, string) error {
	return exec.Command(reindexTool, "--all").Run()
}
