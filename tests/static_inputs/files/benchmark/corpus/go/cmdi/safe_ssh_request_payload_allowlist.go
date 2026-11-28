// Negative twin of ssh_request_payload.go: only commands in a fixed
// allowlist reach exec.Command.
package sshd

import (
	"os/exec"

	"golang.org/x/crypto/ssh"
)

var allowed = map[string]bool{"git-upload-pack": true, "git-receive-pack": true}

func serve(in <-chan *ssh.Request) {
	for req := range in {
		if req.Type != "exec" {
			continue
		}
		cmd := string(req.Payload[4:])
		if !allowed[cmd] {
			continue
		}
		exec.Command(cmd).Run()
	}
}
