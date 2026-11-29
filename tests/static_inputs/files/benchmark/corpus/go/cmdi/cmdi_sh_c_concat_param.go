package gitutil

import (
	"context"
	"os/exec"
)

// ListDir runs ls through a shell; a directory such as `x; rm -rf ~` runs a
// second command.
func ListDir(ctx context.Context, dir string) ([]byte, error) {
	return exec.CommandContext(ctx, "sh", "-c", "ls -la "+dir).Output()
}
