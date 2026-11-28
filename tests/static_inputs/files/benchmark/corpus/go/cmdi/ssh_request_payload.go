// An SSH server hands the payload of each "exec" request to a shell, so the
// connected client picks the command line.
package sshd

import (
	"os/exec"

	"golang.org/x/crypto/ssh"
)

func serve(in <-chan *ssh.Request) {
	for req := range in {
		if req.Type != "exec" {
			continue
		}
		cmd := string(req.Payload[4:])
		exec.Command("sh", "-c", cmd).Run()
	}
}
