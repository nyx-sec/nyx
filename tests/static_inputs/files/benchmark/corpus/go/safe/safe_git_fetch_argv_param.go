package gitutil

import (
	"context"
	"os/exec"
)

// FetchBranch runs git with an argv list; no shell parses the arguments.
func FetchBranch(ctx context.Context, remote string, branch string) error {
	return exec.CommandContext(ctx, "git", "fetch", "--", remote, branch).Run()
}

// syncMain is the only caller and passes fixed names.
func syncMain() error {
	return FetchBranch(context.Background(), "origin", "main")
}
