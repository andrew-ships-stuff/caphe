package audit

import (
	"testing"

	"github.com/andrew-ships-stuff/caphe/internal/compiler"
	capheruntime "github.com/andrew-ships-stuff/caphe/internal/runtime"
)

func TestCoverageNeverCallsEmptyOrFailedScansComplete(t *testing.T) {
	plan := &compiler.Plan{Tasks: []compiler.PlanTask{{ID: "scan", Uses: "scanner.grype"}, {ID: "normalize", Uses: "core.normalize"}}}
	for _, status := range []capheruntime.TaskStatus{capheruntime.StatusSkipped, capheruntime.StatusFailed} {
		coverage := scanCoverage(plan, []capheruntime.TaskResult{{ID: "scan", Uses: "scanner.grype", Status: status}, {ID: "normalize", Uses: "core.normalize", Status: capheruntime.StatusSucceeded}})
		if coverage.Complete || len(coverage.Succeeded) != 0 {
			t.Fatalf("false coverage: %+v", coverage)
		}
	}
	if scanCoverage(&compiler.Plan{}, nil).Complete {
		t.Fatal("empty scan called complete")
	}
}

func TestCoverageDistinguishesScannerOutcomes(t *testing.T) {
	plan := &compiler.Plan{Tasks: []compiler.PlanTask{
		{ID: "clean", Uses: "scanner.syft"},
		{ID: "missing", Uses: "scanner.gitleaks"},
		{ID: "bad-data", Uses: "scanner.grype"},
		{ID: "bad-rules", Uses: "scanner.opengrep", With: map[string]any{"ruleset": "caphe:standalone-rules"}},
		{ID: "blocked", Uses: "scanner.grype"},
	}}
	tasks := []capheruntime.TaskResult{
		{ID: "clean", Status: capheruntime.StatusSucceeded, ToolVersion: "1.0"},
		{ID: "missing", Status: capheruntime.StatusSkipped, ErrorClass: "tool_unavailable", Error: "scanner unavailable"},
		{ID: "bad-data", Status: capheruntime.StatusFailed, ErrorClass: "execution_error", Error: "database expired"},
		{ID: "bad-rules", Status: capheruntime.StatusFailed, ErrorClass: "execution_error", Error: "ruleset missing"},
		{ID: "blocked", Status: capheruntime.StatusSkipped, ErrorClass: "dependency_failed", Error: "upstream scanner failed"},
	}
	c := scanCoverage(plan, tasks)
	if c.Complete || len(c.Scanners) != 5 || len(c.Succeeded) != 1 || len(c.Unavailable) != 1 || len(c.Failed) != 3 {
		t.Fatalf("unexpected coverage: %+v", c)
	}
	if got := c.Scanners[0]; got.Status != capheruntime.StatusSucceeded || got.Availability != "available" || got.FindingCount != 0 || got.ToolVersion != "1.0" {
		t.Fatalf("clean scanner: %+v", got)
	}
	if got := c.Scanners[1]; got.Availability != "unavailable" || got.Reason != "scanner unavailable" || got.ToolVersion != "unknown" {
		t.Fatalf("missing scanner: %+v", got)
	}
	if got := c.Scanners[2]; got.Availability != "unknown" || got.Reason != "database expired" || got.RuleDataIdentity != "unknown" {
		t.Fatalf("bad database: %+v", got)
	}
	if got := c.Scanners[3]; got.ConfiguredRuleset != "caphe:standalone-rules" || got.Reason != "ruleset missing" {
		t.Fatalf("bad ruleset: %+v", got)
	}
	if got := c.Scanners[4]; got.Availability != "unknown" || got.Reason != "upstream scanner failed" {
		t.Fatalf("blocked scanner: %+v", got)
	}
}

func TestCoverageRecordsRulePackEvidence(t *testing.T) {
	identity := &compiler.RulePackIdentity{Reference: "caphe:rules-core", Status: "pinned", Version: "1.0.0", Digest: "sha256:abc", RuleCount: 4, EngineVersion: "2.2.0"}
	plan := &compiler.Plan{Tasks: []compiler.PlanTask{{ID: "sast", Uses: "scanner.opengrep", RulePack: identity}}}
	coverage := scanCoverage(plan, []capheruntime.TaskResult{{ID: "sast", Status: capheruntime.StatusSucceeded, ToolVersion: "2.2.0"}})
	got := coverage.Scanners[0]
	if got.RuleDataIdentity != "pinned" || got.PackDigest != identity.Digest || got.PackVersion != identity.Version || got.RuleCount != identity.RuleCount || got.PackEngineVersion != identity.EngineVersion || got.ToolVersion != "2.2.0" {
		t.Fatalf("rule pack evidence lost: %+v", got)
	}
}
