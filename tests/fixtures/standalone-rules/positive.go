package fixtures

import (
	"crypto/tls"
	"os/exec"
)

func unsafeGo(command string) (*exec.Cmd, *tls.Config) {
	return exec.Command("sh", "-c", command), &tls.Config{InsecureSkipVerify: true} // fixture
}
