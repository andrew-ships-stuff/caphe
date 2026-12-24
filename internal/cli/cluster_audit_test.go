package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/audit"
	"github.com/andrew-ships-stuff/caphe/internal/cluster"
)

func TestClusterAuditDirectoryReturnsVerifiedBundle(t *testing.T) {
	const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	bundle := audit.Bundle{SchemaVersion: audit.SchemaVersion, GeneratedAt: time.Now().UTC(), Target: "fixture", Status: "incomplete", Metrics: audit.Metrics{Findings: 2, BySeverity: map[string]int{}, ByTool: map[string]int{}}}
	if err := audit.RecomputeDigest(&bundle); err != nil {
		t.Fatal(err)
	}
	var submitted cluster.Submission
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/workflows":
			_ = json.NewEncoder(w).Encode(map[string]any{"workflows": []string{digest}})
		case "/v1/jobs":
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				t.Errorf("parse submission: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if err := json.Unmarshal([]byte(r.FormValue("metadata")), &submitted); err != nil {
				t.Errorf("decode submission: %v", err)
			}
			file, _, err := r.FormFile("archive")
			if err != nil {
				t.Errorf("archive missing: %v", err)
			} else {
				_ = file.Close()
			}
			_ = json.NewEncoder(w).Encode(cluster.Job{ID: "job-0123456789abcdef0123456789abcdef", Phase: cluster.PhaseQueued})
		case "/v1/jobs/job-0123456789abcdef0123456789abcdef":
			_ = json.NewEncoder(w).Encode(cluster.Job{ID: "job-0123456789abcdef0123456789abcdef", Phase: cluster.PhaseSucceeded})
		case "/v1/jobs/job-0123456789abcdef0123456789abcdef/bundle":
			_ = json.NewEncoder(w).Encode(bundle)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "go.mod"), []byte("module example.com/test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "audit.json")
	var stdout, stderr bytes.Buffer
	err := Execute(context.Background(), []string{"cluster", "audit", target, "--endpoint", server.URL, "--token", strings.Repeat("x", 32), "--output", output, "--json"}, &stdout, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if submitted.WorkflowDigest != digest || submitted.Source.Kind != "archive" {
		t.Fatalf("submission = %#v", submitted)
	}
	got, err := audit.ReadJSON(output)
	if err != nil {
		t.Fatal(err)
	}
	if got.Digest != bundle.Digest || !strings.Contains(stdout.String(), `"findings": 2`) {
		t.Fatalf("bundle or CLI response mismatch: %s", stdout.String())
	}
}
