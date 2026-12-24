package storage

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/andrew-ships-stuff/caphe/internal/adapters"
	"github.com/andrew-ships-stuff/caphe/internal/findings"
)

func TestTaskAndFindingsCommitAtomically(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	f := findings.Finding{ID: "atomic", Tool: "scanner.test", RuleID: "r", Title: "test"}
	if err := s.SaveTaskWithFindings(ctx, "missing", "scan", "succeeded", 1, "sha256:x", "", "", 0, []findings.Finding{f}); err == nil {
		t.Fatal("missing execution accepted")
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM task_runs WHERE execution_id='missing'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("task row after rollback: %d, %v", count, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE execution_id='missing'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("finding row after rollback: %d, %v", count, err)
	}
	if err := s.BeginExecution(ctx, "run", "sha256:lock", "."); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveTaskWithFindings(ctx, "run", "scan", "succeeded", 1, "sha256:x", "", "", 0, []findings.Finding{f}); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := s.db.QueryRowContext(ctx, `SELECT status FROM task_runs WHERE execution_id='run' AND task_id='scan'`).Scan(&status); err != nil || status != "succeeded" {
		t.Fatalf("task status = %q, %v", status, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE execution_id='run'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("finding count = %d, %v", count, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT status FROM task_runs WHERE execution_id='missing'`).Scan(&status); err != sql.ErrNoRows {
		t.Fatalf("missing row: %v", err)
	}
}

func TestCheckpointMigrationFromSchemaOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	old, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE TABLE executions(id TEXT PRIMARY KEY, workflow_digest TEXT NOT NULL, target TEXT NOT NULL, started_at TEXT NOT NULL, finished_at TEXT, status TEXT NOT NULL, manifest_json BLOB)`,
		`CREATE TABLE task_runs(execution_id TEXT NOT NULL, task_id TEXT NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL, artifact_digest TEXT, error_class TEXT, error_message TEXT, duration_ms INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(execution_id,task_id))`,
		`CREATE TABLE findings(id TEXT NOT NULL, execution_id TEXT NOT NULL, tool TEXT NOT NULL, rule_id TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL, finding_json BLOB NOT NULL, observed_at TEXT NOT NULL, PRIMARY KEY(id,execution_id))`,
		`INSERT INTO executions(id,workflow_digest,target,started_at,status) VALUES('old','sha256:old','.','now','succeeded')`,
	} {
		if _, err := old.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	old.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	checkpoint, err := s.GetExecutionCheckpoint(t.Context(), "old")
	if err != nil || checkpoint.TargetDigest != "" {
		t.Fatalf("migrated legacy checkpoint: %+v %v", checkpoint, err)
	}
	if err := s.BeginCheckpointExecution(t.Context(), "new", "sha256:new", ".", "sha256:target"); err != nil {
		t.Fatal(err)
	}
	checkpoint, err = s.GetExecutionCheckpoint(t.Context(), "new")
	if err != nil || checkpoint.TargetDigest != "sha256:target" {
		t.Fatalf("new checkpoint: %+v %v", checkpoint, err)
	}
}

func TestSameAdvisoryRetainsDistinctPackages(t *testing.T) {
	parsed, err := adapters.ParseScannerOutput("scanner.grype", []byte(`{"matches":[{"vulnerability":{"id":"CVE-2026-1","severity":"High"},"artifact":{"name":"first","version":"1"}},{"vulnerability":{"id":"CVE-2026-1","severity":"High"},"artifact":{"name":"second","version":"1"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(filepath.Join(t.TempDir(), "findings.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.BeginExecution(t.Context(), "run", "digest", "."); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveFindings(t.Context(), "run", parsed.Findings); err != nil {
		t.Fatal(err)
	}
	items, err := store.ListFindingsForExecution(t.Context(), "run")
	if err != nil || len(items) != 2 {
		t.Fatalf("package evidence lost: %v %v", items, err)
	}
}

func TestFindingRoundTripAndGraphNode(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	if err := s.BeginExecution(ctx, "e1", "sha256:x", "."); err != nil {
		t.Fatal(err)
	}
	f := findings.Finding{ID: "f1", Fingerprint: "f1", Tool: "scanner.test", RuleID: "r1", Title: "test", Severity: findings.SeverityHigh}
	if err := s.SaveFindings(ctx, "e1", []findings.Finding{f}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetFinding(ctx, "f1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Tool != f.Tool {
		t.Fatalf("got %#v", got)
	}
	g, err := s.GraphForFinding(ctx, "f1")
	if err != nil {
		t.Fatal(err)
	}
	if g["node"] == nil {
		t.Fatal("graph node absent")
	}
}

func TestListFindingsForExecutionDoesNotUseLatestRun(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	for _, id := range []string{"e1", "e2"} {
		if err := s.BeginExecution(ctx, id, "sha256:x", "."); err != nil {
			t.Fatal(err)
		}
		f := findings.Finding{ID: "finding-" + id, Fingerprint: "finding-" + id, Tool: "scanner.test", RuleID: id, Title: id}
		if err := s.SaveFindings(ctx, id, []findings.Finding{f}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.ListFindingsForExecution(ctx, "e1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "finding-e1" {
		t.Fatalf("unexpected findings: %#v", got)
	}
}

func TestAICacheAndHypothesisRemainHypothesized(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	if err := s.BeginExecution(ctx, "e1", "sha256:x", "."); err != nil {
		t.Fatal(err)
	}
	f := findings.Finding{ID: "f1", Fingerprint: "f1", Tool: "scanner.test", RuleID: "r", Title: "observed"}
	if err := s.SaveFindings(ctx, "e1", []findings.Finding{f}); err != nil {
		t.Fatal(err)
	}
	response := []byte(`{"confidence":"hypothesis"}`)
	if err := s.PutAICache(ctx, "key", response, "sha256:model", "p1", "s1"); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.GetAICache(ctx, "key")
	if err != nil || !ok || string(got) != string(response) {
		t.Fatalf("cache got=%s ok=%v err=%v", got, ok, err)
	}
	id, err := s.SaveInvariantHypothesis(ctx, "f1", "sha256:model", "key", map[string]any{"confidence": "hypothesis"})
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.GraphForFinding(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	node := g["node"].(map[string]any)
	if node["status"] != "hypothesized" {
		t.Fatalf("model output promoted: %#v", node)
	}
}
