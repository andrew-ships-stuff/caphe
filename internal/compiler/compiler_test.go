package compiler

import (
	"strings"
	"testing"

	"github.com/andrew-ships-stuff/caphe/internal/adapters"
	"github.com/andrew-ships-stuff/caphe/internal/workflow"
)

func compileYAML(t *testing.T, src string) (*Plan, error) {
	t.Helper()
	w, err := workflow.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	r := adapters.NewRegistry(adapters.NewCore("core.normalize"), adapters.NewCore("core.correlate"))
	return New(r).Compile(w)
}

func TestCanonicalDigestIgnoresTaskOrder(t *testing.T) {
	a := `apiVersion: caphe.dev/v1alpha1
kind: SecurityWorkflow
metadata: {name: test, version: "1"}
spec:
  target: {type: repository}
  policies: {network: restricted}
  tasks:
    - {id: b, uses: core.correlate, needs: [a]}
    - {id: a, uses: core.normalize}
`
	b := strings.Replace(a, "    - {id: b, uses: core.correlate, needs: [a]}\n    - {id: a, uses: core.normalize}", "    - {id: a, uses: core.normalize}\n    - {id: b, uses: core.correlate, needs: [a]}", 1)
	pa, err := compileYAML(t, a)
	if err != nil {
		t.Fatal(err)
	}
	pb, err := compileYAML(t, b)
	if err != nil {
		t.Fatal(err)
	}
	if pa.Digest != pb.Digest {
		t.Fatalf("semantic equivalents differ: %s != %s", pa.Digest, pb.Digest)
	}
}

func TestCycleRejected(t *testing.T) {
	src := `apiVersion: caphe.dev/v1alpha1
kind: SecurityWorkflow
metadata: {name: test, version: "1"}
spec:
  target: {type: repository}
  tasks:
    - {id: a, uses: core.normalize, needs: [b]}
    - {id: b, uses: core.correlate, needs: [a]}
`
	_, err := compileYAML(t, src)
	if err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected cycle error, got %v", err)
	}
}

func TestCommandConfigurationRejected(t *testing.T) {
	src := `apiVersion: caphe.dev/v1alpha1
kind: SecurityWorkflow
metadata: {name: test, version: "1"}
spec:
  target: {type: repository}
  tasks:
    - id: a
      uses: core.normalize
      with: {command: "rm -rf /"}
`
	_, err := compileYAML(t, src)
	if err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("expected security rejection, got %v", err)
	}
}

func TestTamperedLockRejected(t *testing.T) {
	p, err := compileYAML(t, `apiVersion: caphe.dev/v1alpha1
kind: SecurityWorkflow
metadata: {name: test, version: "1"}
spec: {target: {type: repository}, tasks: [{id: a, uses: core.normalize}]}
`)
	if err != nil {
		t.Fatal(err)
	}
	p.Workflow.Version = "2"
	r := adapters.NewRegistry(adapters.NewCore("core.normalize"), adapters.NewCore("core.correlate"))
	if err := ValidateLock(p, r); err == nil {
		t.Fatal("tampered lock accepted")
	}
}

func TestRehashedUnsafeLockRejected(t *testing.T) {
	base, err := compileYAML(t, `apiVersion: caphe.dev/v1alpha1
kind: SecurityWorkflow
metadata: {name: test, version: "1"}
spec: {target: {type: repository}, tasks: [{id: a, uses: core.normalize}, {id: b, uses: core.correlate, needs: [a]}]}
`)
	if err != nil {
		t.Fatal(err)
	}
	registry := adapters.NewRegistry(adapters.NewCore("core.normalize"), adapters.NewCore("core.correlate"))
	if err := ValidateLock(base, registry); err != nil {
		t.Fatalf("compiled lock rejected: %v", err)
	}
	for _, mutate := range []func(*Plan){
		func(p *Plan) { p.Tasks[0].Runtime.Retries = 99 },
		func(p *Plan) { p.Tasks[1].Needs = []string{"missing"} },
		func(p *Plan) { p.Tasks[0].With = map[string]any{"command": "unsafe"} },
		func(p *Plan) { p.Tasks[0].OutputSchema = map[string]string{"fake": "artifact"} },
	} {
		copy := *base
		copy.Tasks = append([]PlanTask(nil), base.Tasks...)
		mutate(&copy)
		copy.Digest, err = Digest(&copy)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateLock(&copy, registry); err == nil {
			t.Fatalf("rehashed unsafe lock accepted: %+v", copy.Tasks)
		}
	}
}

func TestUndeclaredTaskReferenceRejected(t *testing.T) {
	src := `apiVersion: caphe.dev/v1alpha1
kind: SecurityWorkflow
metadata: {name: test, version: "1"}
spec:
  target: {type: repository}
  tasks:
    - {id: a, uses: core.normalize}
    - id: b
      uses: core.correlate
      with: {input: "${tasks.a.outputs.normalized}"}
`
	_, err := compileYAML(t, src)
	if err == nil || !strings.Contains(err.Error(), "without declaring") {
		t.Fatalf("expected reference error, got %v", err)
	}
}

func TestTypedReferences(t *testing.T) {
	r := adapters.NewRegistry(adapters.NewScanner("scanner.syft", "syft"), adapters.NewScanner("scanner.grype", "grype"))
	base := `apiVersion: caphe.dev/v1alpha1
kind: SecurityWorkflow
metadata: {name: test, version: "1"}
spec:
  target: {type: repository}
  tasks:
    - {id: one, uses: scanner.syft, optional: true}
    - {id: two, uses: scanner.syft, optional: true}
    - id: consume
      uses: scanner.grype
      needs: [one, two]
      with: {input: "${tasks.one.outputs.sbom}"}
`
	cases := []struct {
		name, src, want string
	}{
		{"valid", base, ""},
		{"wrong type", strings.Replace(base, "outputs.sbom", "outputs.findings", 1), "cannot accept"},
		{"wrong key", strings.Replace(base, "with: {input:", "with: {source:", 1), "cannot accept"},
		{"optional edge", strings.Replace(base, "needs: [one, two]", "needs: [one, two]\n      optionalNeeds: [one]", 1), "optional dependency"},
		{"interpolation", strings.Replace(base, "${tasks.one.outputs.sbom}", "prefix-${tasks.one.outputs.sbom}", 1), "invalid or interpolated"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, err := workflow.Parse([]byte(tc.src))
			if err != nil {
				t.Fatal(err)
			}
			p, err := New(r).Compile(w)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if p.SchemaVersion != "caphe.dev/lock/v1alpha3" {
					t.Fatalf("schema version = %q", p.SchemaVersion)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestOpengrepRulePackLockIdentity(t *testing.T) {
	registry := adapters.NewRegistry(adapters.NewScanner("scanner.opengrep", "opengrep"))
	base := `apiVersion: caphe.dev/v1alpha1
kind: SecurityWorkflow
metadata: {name: test, version: "1"}
spec: {target: {type: repository}, tasks: [{id: sast, uses: scanner.opengrep}]}
`
	w, err := workflow.Parse([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := New(registry).Compile(w)
	if err != nil {
		t.Fatal(err)
	}
	pack := plan.Tasks[0].RulePack
	if pack == nil || pack.Reference != "caphe:rules-core" || pack.Status != "pinned" || !strings.HasPrefix(pack.Digest, "sha256:") || pack.RuleCount == 0 || pack.EngineVersion == "" {
		t.Fatalf("missing bundled pack identity: %+v", pack)
	}
	if err := ValidateLock(plan, registry); err != nil {
		t.Fatalf("valid lock rejected: %v", err)
	}
	copy := *plan
	copy.Tasks = append([]PlanTask(nil), plan.Tasks...)
	corrupt := *pack
	corrupt.Digest = "sha256:" + strings.Repeat("0", 64)
	copy.Tasks[0].RulePack = &corrupt
	copy.Digest, err = Digest(&copy)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateLock(&copy, registry); err == nil {
		t.Fatal("rehashed lock with false pack digest accepted")
	}
	legacy := *plan
	legacy.SchemaVersion = "caphe.dev/lock/v1alpha2"
	if err := ValidateLock(&legacy, registry); err == nil || !strings.Contains(err.Error(), "Recompile") {
		t.Fatalf("old lock did not receive migration instructions: %v", err)
	}
}

func TestOpengrepExternalRuleIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, ref, digest, status, wantError string
	}{
		{"local unpinned", "rules.yaml", "", "unpinned", ""},
		{"local pinned", "rules.yaml", "sha256:" + strings.Repeat("a", 64), "pinned", ""},
		{"remote unpinned", "p/security-audit", "", "unpinned", ""},
		{"remote digest rejected", "p/security-audit", "sha256:" + strings.Repeat("a", 64), "", "cannot be verified"},
		{"URL digest rejected", "https://example.org/rules.yaml", "sha256:" + strings.Repeat("a", 64), "", "cannot be verified"},
		{"old standalone rejected", "caphe:standalone-rules", "", "", "recompile"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := map[string]any{"ruleset": tc.ref}
			if tc.digest != "" {
				cfg["rulesetDigest"] = tc.digest
			}
			identity, err := ruleIdentity("scanner.opengrep", cfg)
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("got %v, want %q", err, tc.wantError)
				}
				return
			}
			if err != nil || identity.Status != tc.status || identity.Digest != tc.digest {
				t.Fatalf("unexpected identity %+v: %v", identity, err)
			}
		})
	}
}
