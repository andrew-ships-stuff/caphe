package temporalworker

import (
	"context"
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/audit"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/testsuite"
)

func validConfig(t *testing.T) Config {
	t.Helper()
	return Config{Target: t.TempDir(), OutputDir: t.TempDir(), Timeout: time.Minute, Concurrency: 2, TaskConcurrency: 1}
}

func TestConfigRejectsUnsafeWorkerSettings(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Config)
	}{
		{"remote plaintext", func(c *Config) { c.Address = "temporal.example:7233" }},
		{"insecure TLS", func(c *Config) { c.TLS = &tls.Config{InsecureSkipVerify: true} }},
		{"bad queue", func(c *Config) { c.TaskQueue = "../other" }},
		{"missing target", func(c *Config) { c.Target = "" }},
		{"long timeout", func(c *Config) { c.Timeout = 25 * time.Hour }},
		{"zero concurrency", func(c *Config) { c.Concurrency = 0 }},
		{"unbounded concurrency", func(c *Config) { c.Concurrency = 17 }},
		{"unbounded task concurrency", func(c *Config) { c.TaskConcurrency = 33 }},
		{"output inside target", func(c *Config) { c.OutputDir = filepath.Join(c.Target, "output") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := validConfig(t)
			tc.mutate(&config)
			if _, err := New(config); err == nil {
				t.Fatal("unsafe Temporal worker configuration accepted")
			}
		})
	}
	if _, err := New(validConfig(t)); err != nil {
		t.Fatalf("valid local configuration rejected: %v", err)
	}
}

func TestAuditWorkflowSummaryOnly(t *testing.T) {
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	want := Summary{Status: "succeeded", BundleDigest: "sha256:test", WorkflowDigest: "sha256:plan", Findings: 3, Coverage: true}
	calls := 0
	env.RegisterActivityWithOptions(func(context.Context) (Summary, error) {
		calls++
		return want, nil
	}, activity.RegisterOptions{Name: ActivityType})
	env.ExecuteWorkflow(AuditWorkflow)
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	var result Summary
	if err := env.GetWorkflowResult(&result); err != nil {
		t.Fatal(err)
	}
	if result != want || calls != 1 {
		t.Fatalf("workflow result=%+v calls=%d", result, calls)
	}
}

func TestAuditActivityWritesVerifiedBundleOnce(t *testing.T) {
	outputDir := t.TempDir()
	config := validConfig(t)
	config.OutputDir = outputDir
	service, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	service.run = func(_ context.Context, options audit.Options) (audit.Bundle, error) {
		calls++
		if options.Target != service.config.Target || options.AI.Enabled || options.Plan == nil {
			t.Fatalf("activity escaped fixed audit contract: %+v", options)
		}
		bundle := audit.Bundle{SchemaVersion: audit.SchemaVersion, Status: "succeeded", WorkflowDigest: options.Plan.Digest, Coverage: audit.Coverage{Complete: true}, Metrics: audit.Metrics{Findings: 0}}
		if err := audit.RecomputeDigest(&bundle); err != nil {
			t.Fatal(err)
		}
		return bundle, nil
	}
	first, err := service.executeAudit(context.Background(), "workflow-1", "run-1")
	if err != nil || first.Status != "succeeded" || !first.Coverage || first.BundleDigest == "" {
		t.Fatalf("first audit: %+v %v", first, err)
	}
	second, err := service.executeAudit(context.Background(), "workflow-1", "run-1")
	if err != nil || second != first || calls != 1 {
		t.Fatalf("retry was not idempotent: %+v calls=%d err=%v", second, calls, err)
	}
	entries, err := os.ReadDir(outputDir)
	if err != nil || len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), "caphe-audit-") {
		t.Fatalf("unexpected bundle files: %+v %v", entries, err)
	}
	path := filepath.Join(outputDir, entries[0].Name())
	if _, err := audit.ReadJSON(path); err != nil {
		t.Fatalf("stored bundle failed digest verification: %v", err)
	}
	if err := os.WriteFile(path, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := service.executeAudit(context.Background(), "workflow-1", "run-1"); err == nil || calls != 1 {
		t.Fatalf("tampered stored bundle was reused: calls=%d err=%v", calls, err)
	}
}
