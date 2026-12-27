package fixtures

import "os/exec"

func safeRun() { exec.Command("git", "status") }
