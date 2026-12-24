package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestTopLevelHelpPrioritizesUserTasks(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := Execute(context.Background(), []string{"--help"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	help := stdout.String()
	for _, command := range []string{"audit", "setup", "doctor", "ui", "cluster", "workflow", "results", "system", "integrations"} {
		if !strings.Contains(help, "\n  "+command+" ") {
			t.Errorf("top-level help omits %s", command)
		}
	}
	for _, command := range []string{"scan", "run", "compile", "findings", "report", "ai", "hardware"} {
		if strings.Contains(help, "\n  "+command+" ") {
			t.Errorf("top-level help exposes %s", command)
		}
	}
	stdout.Reset()
	if err := Execute(context.Background(), []string{"workflow", "--help"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "\n  scan ") {
		t.Fatal("workflow help omits scan")
	}
	stdout.Reset()
	if err := Execute(context.Background(), []string{"scan", "--help"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
}
