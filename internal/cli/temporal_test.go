package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestTemporalWorkerHelpAndValidation(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := Execute(context.Background(), []string{"temporal", "worker", "--help"}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--target", "--task-queue", "--concurrency", "--tls-ca-file"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("Temporal help missing %s: %s", want, out.String())
		}
	}
	for _, tc := range []struct {
		name, target, wanted string
		args                 []string
	}{
		{"target required", "", "required flag", nil},
		{"remote plaintext", ".", "requires TLS", []string{"--address", "remote.example:7233"}},
		{"bad concurrency", ".", "audit concurrency", []string{"--concurrency", "17"}},
		{"TLS files without TLS", ".", "require --tls", []string{"--tls-ca-file", "ca.pem"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"temporal", "worker"}
			if tc.target != "" {
				args = append(args, "--target", tc.target)
			}
			args = append(args, tc.args...)
			var output, errors bytes.Buffer
			err := Execute(context.Background(), args, &output, &errors)
			if err == nil || !strings.Contains(err.Error(), tc.wanted) {
				t.Fatalf("expected %q, got %v", tc.wanted, err)
			}
		})
	}
}
