package fixtures

import (
	"crypto/tls"
	"os/exec"
)

func saferGo() (*exec.Cmd, *tls.Config) {
	return exec.Command("git", "status"), &tls.Config{MinVersion: tls.VersionTLS13}
}
