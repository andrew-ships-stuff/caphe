package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/andrew-ships-stuff/caphe/internal/adapters"
	"github.com/andrew-ships-stuff/caphe/internal/artifacts"
	"github.com/andrew-ships-stuff/caphe/internal/compiler"
	"github.com/andrew-ships-stuff/caphe/internal/findings"
	"github.com/andrew-ships-stuff/caphe/internal/storage"
	"github.com/andrew-ships-stuff/caphe/internal/workflow"
)

type ioAdapter struct {
	fixedAdapter
	raw  []byte
	seen *string
}

type resumeAdapter struct {
	fixedAdapter
	path      string
	calls     *int
	failFirst bool
}

type mutatingResumeAdapter struct {
	resumeAdapter
	source string
}

func (a mutatingResumeAdapter) Execute(ctx context.Context, request adapters.Request) (adapters.Result, error) {
	result, err := a.resumeAdapter.Execute(ctx, request)
	if err != nil {
		return result, err
	}
	if err := os.WriteFile(a.source, []byte("changed during scan"), 0o600); err != nil {
		return adapters.Result{}, err
	}
	return result, nil
}

func (a resumeAdapter) Detect(context.Context) adapters.ToolInfo {
	return adapters.ToolInfo{ID: a.id, Available: true, Path: a.path, Version: "test-v1"}
}

func (a resumeAdapter) Execute(_ context.Context, _ adapters.Request) (adapters.Result, error) {
	*a.calls++
	if a.failFirst && *a.calls == 1 {
		return adapters.Result{}, errors.New("first attempt fails")
	}
	return adapters.Result{Raw: []byte(a.id), Version: "test-v1"}, nil
}

func TestResumeReusesVerifiedTaskAndRerunsFailure(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "source.go"), []byte("package main"), 0o600); err != nil {
		t.Fatal(err)
	}
	tool := filepath.Join(root, "tool")
	if err := os.WriteFile(tool, []byte("tool-v1"), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(filepath.Join(root, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	aCalls, bCalls := 0, 0
	reg := adapters.NewRegistry(
		resumeAdapter{fixedAdapter: fixedAdapter{id: "scanner.syft"}, path: tool, calls: &aCalls},
		resumeAdapter{fixedAdapter: fixedAdapter{id: "scanner.grype"}, path: tool, calls: &bCalls, failFirst: true},
	)
	w, err := workflow.Parse([]byte(`apiVersion: caphe.dev/v1alpha1
kind: SecurityWorkflow
metadata: {name: test, version: "1"}
spec:
  target: {type: repository}
  tasks:
    - {id: sbom, uses: scanner.syft}
    - id: dependencies
      uses: scanner.grype
      needs: [sbom]
      with: {input: "${tasks.sbom.outputs.sbom}"}
`))
	if err != nil {
		t.Fatal(err)
	}
	p, err := compiler.New(reg).Compile(w)
	if err != nil {
		t.Fatal(err)
	}
	store := artifacts.New(filepath.Join(root, "artifacts"))
	executor := New(reg, store, db, 1)
	first, err := executor.Run(t.Context(), p, target)
	if err == nil || first.Status != "partial_failure" || aCalls != 1 || bCalls != 1 {
		t.Fatalf("first run: %+v err=%v calls=%d,%d", first, err, aCalls, bCalls)
	}
	resumed, err := executor.Resume(t.Context(), p, target, first.ExecutionID)
	reusedSBOM := false
	for _, task := range resumed.Tasks {
		if task.ID == "sbom" {
			reusedSBOM = task.Reused
		}
	}
	if err != nil || resumed.Status != "succeeded" || aCalls != 1 || bCalls != 2 || !reusedSBOM {
		t.Fatalf("resume: %+v err=%v calls=%d,%d", resumed, err, aCalls, bCalls)
	}
	var sbomDigest string
	for _, task := range resumed.Tasks {
		if task.ID == "sbom" {
			sbomDigest = task.ArtifactDigest
		}
	}
	artifactPath, err := store.VerifiedPath(sbomDigest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artifactPath, []byte("corrupted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := executor.Resume(t.Context(), p, target, first.ExecutionID); err != nil || aCalls != 2 {
		t.Fatalf("artifact corruption did not rerun scanner: %v calls=%d", err, aCalls)
	}
	if _, err := store.VerifiedPath(sbomDigest); err != nil {
		t.Fatalf("rerun did not repair corrupt artifact: %v", err)
	}
	if err := os.WriteFile(tool, []byte("tool-v2"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := executor.Resume(t.Context(), p, target, first.ExecutionID); err != nil || aCalls != 3 {
		t.Fatalf("tool change did not rerun scanner: %v calls=%d", err, aCalls)
	}
	if err := os.WriteFile(filepath.Join(target, "source.go"), []byte("package changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := executor.Resume(t.Context(), p, target, first.ExecutionID); err == nil {
		t.Fatal("changed target accepted")
	}
}

func TestChangedTargetDuringExecutionCannotResume(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(target, "source.go")
	if err := os.WriteFile(source, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	tool := filepath.Join(root, "tool")
	if err := os.WriteFile(tool, []byte("tool-v1"), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(filepath.Join(root, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	calls := 0
	registry := adapters.NewRegistry(mutatingResumeAdapter{resumeAdapter: resumeAdapter{fixedAdapter: fixedAdapter{id: "scanner.syft"}, path: tool, calls: &calls}, source: source})
	definition, err := workflow.Parse([]byte("apiVersion: caphe.dev/v1alpha1\nkind: SecurityWorkflow\nmetadata: {name: test, version: '1'}\nspec: {target: {type: repository}, tasks: [{id: scan, uses: scanner.syft}]}"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := compiler.New(registry).Compile(definition)
	if err != nil {
		t.Fatal(err)
	}
	executor := New(registry, artifacts.New(filepath.Join(root, "artifacts")), db, 1)
	first, err := executor.Run(t.Context(), plan, target)
	if err == nil || first.Status != "partial_failure" || calls != 1 {
		t.Fatalf("mutating run: %+v err=%v calls=%d", first, err, calls)
	}
	if err := os.WriteFile(source, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := executor.Resume(t.Context(), plan, target, first.ExecutionID); err == nil || calls != 1 {
		t.Fatalf("changed-target checkpoint was reusable: err=%v calls=%d", err, calls)
	}
}

func (a ioAdapter) Execute(_ context.Context, req adapters.Request) (adapters.Result, error) {
	if a.seen != nil {
		b, err := os.ReadFile(req.Inputs["input"])
		if err != nil {
			return adapters.Result{}, err
		}
		*a.seen = string(b)
	}
	return adapters.Result{Raw: a.raw}, nil
}

func TestDeclaredSBOMProducerControlsInput(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	seen := ""
	reg := adapters.NewRegistry(
		ioAdapter{fixedAdapter: fixedAdapter{id: "scanner.syft"}, raw: []byte("chosen")},
		ioAdapter{fixedAdapter: fixedAdapter{id: "scanner.fixed"}, raw: []byte("unrelated")},
		ioAdapter{fixedAdapter: fixedAdapter{id: "scanner.grype"}, raw: []byte("result"), seen: &seen},
	)
	w, err := workflow.Parse([]byte(`apiVersion: caphe.dev/v1alpha1
kind: SecurityWorkflow
metadata: {name: test, version: "1"}
spec:
  target: {type: repository}
  tasks:
    - {id: a, uses: scanner.syft}
    - {id: z, uses: scanner.fixed}
    - id: consume
      uses: scanner.grype
      needs: [a, z]
      with: {input: "${tasks.a.outputs.sbom}"}
`))
	if err != nil {
		t.Fatal(err)
	}
	p, err := compiler.New(reg).Compile(w)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(reg, artifacts.New(filepath.Join(dir, "artifacts")), db, 2).Run(t.Context(), p, target); err != nil {
		t.Fatal(err)
	}
	if seen != "chosen" {
		t.Fatalf("consumer received %q", seen)
	}
}

type failingAdapter struct {
	fixedAdapter
	err error
}

func (f failingAdapter) Execute(context.Context, adapters.Request) (adapters.Result, error) {
	return adapters.Result{}, f.err
}

func TestOptionalFailureIsNotUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name, message string
		status        TaskStatus
	}{
		{"absent", "scanner unavailable", StatusSkipped},
		{"broken", "invalid vulnerability database", StatusFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "target")
			if err := os.Mkdir(target, 0o700); err != nil {
				t.Fatal(err)
			}
			store, err := storage.Open(filepath.Join(dir, "state.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			scanErr := errors.New(tc.message)
			if tc.name == "absent" {
				scanErr = fmt.Errorf("%s: %w", tc.message, exec.ErrNotFound)
			}
			registry := adapters.NewRegistry(failingAdapter{fixedAdapter: fixedAdapter{id: "scanner.fixed"}, err: scanErr})
			definition, err := workflow.Parse([]byte("apiVersion: caphe.dev/v1alpha1\nkind: SecurityWorkflow\nmetadata: {name: test, version: '1'}\nspec: {target: {type: repository}, tasks: [{id: scan, uses: scanner.fixed, optional: true}]}"))
			if err != nil {
				t.Fatal(err)
			}
			plan, err := compiler.New(registry).Compile(definition)
			if err != nil {
				t.Fatal(err)
			}
			manifest, err := New(registry, artifacts.New(filepath.Join(dir, "artifacts")), store, 1).Run(t.Context(), plan, target)
			if err != nil || manifest.Status != "incomplete" || manifest.Tasks[0].Status != tc.status {
				t.Fatalf("manifest=%+v err=%v", manifest, err)
			}
		})
	}
}

type fixedAdapter struct{ id string }

func (f fixedAdapter) ID() string                          { return f.id }
func (f fixedAdapter) Version() string                     { return "test-v1" }
func (f fixedAdapter) Capabilities() []adapters.Capability { return []adapters.Capability{"test"} }
func (f fixedAdapter) Detect(context.Context) adapters.ToolInfo {
	return adapters.ToolInfo{ID: f.id, Available: true, Version: f.Version()}
}
func (f fixedAdapter) Validate(json.RawMessage) error { return nil }
func (f fixedAdapter) Execute(context.Context, adapters.Request) (adapters.Result, error) {
	return adapters.Result{
		Raw: []byte(`{"fixed":true}`),
		Findings: findings.Result{Findings: []findings.Finding{{
			ID: "f1", Fingerprint: "f1", Tool: f.id, RuleID: "r1", Title: "test",
			Severity: findings.SeverityHigh, Location: findings.Location{Path: "main.go", StartLine: 1},
		}}},
	}, nil
}

func TestExecutorPersistsFindingsAndArtifacts(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(filepath.Join(dir, "caphe.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	reg := adapters.NewRegistry(fixedAdapter{id: "scanner.fixed"})
	w, err := workflow.Parse([]byte(`apiVersion: caphe.dev/v1alpha1
kind: SecurityWorkflow
metadata: {name: test, version: "1"}
spec: {target: {type: repository}, tasks: [{id: scan, uses: scanner.fixed}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	p, err := compiler.New(reg).Compile(w)
	if err != nil {
		t.Fatal(err)
	}
	var events []TaskEvent
	var eventsMu sync.Mutex
	m, err := New(reg, artifacts.New(filepath.Join(dir, "artifacts")), db, 2).WithProgress(func(event TaskEvent) {
		eventsMu.Lock()
		defer eventsMu.Unlock()
		events = append(events, event)
	}).Run(t.Context(), p, target)
	if err != nil {
		t.Fatal(err)
	}
	if m.Status != "succeeded" || m.FindingCount != 1 || m.Tasks[0].ArtifactDigest == "" {
		t.Fatalf("unexpected manifest: %#v", m)
	}
	if m.Tasks[0].Uses != "scanner.fixed" {
		t.Fatalf("task uses = %q, want scanner.fixed", m.Tasks[0].Uses)
	}
	if len(events) != 2 || events[0].Done || !events[1].Done || events[1].Result.FindingCount != 1 {
		t.Fatalf("unexpected progress events: %#v", events)
	}
	got, err := db.ListFindings(t.Context())
	if err != nil || len(got) != 1 {
		t.Fatalf("findings=%#v err=%v", got, err)
	}
}
