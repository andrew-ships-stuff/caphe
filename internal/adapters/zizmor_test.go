package adapters

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/andrew-ships-stuff/caphe/internal/findings"
)

const zizmorSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"zizmor"}},"invocations":[{"executionSuccessful":true}],"results":[{"ruleId":"zizmor/template-injection","level":"warning","message":{"text":"unsafe workflow expression"},"properties":{"zizmor/severity":"Medium","zizmor/confidence":"High","private":"sensitive marker"},"codeFlows":[{"source":"sensitive marker"}],"locations":[{"physicalLocation":{"artifactLocation":{"uri":".github/workflows/ci.yml"},"region":{"startLine":7,"snippet":{"text":"sensitive marker"}}}}]}]}]}`

func TestZizmorParserAndRedaction(t *testing.T) {
	raw, err := redactZizmorOutput([]byte(zizmorSARIF))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "sensitive marker") || strings.Contains(string(raw), "snippet") || strings.Contains(string(raw), "codeFlows") {
		t.Fatalf("source excerpt was retained: %s", raw)
	}
	parsed, err := ParseScannerOutput("scanner.zizmor", raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.Findings) != 1 || parsed.Findings[0].RuleID != "zizmor/template-injection" || parsed.Findings[0].Severity != findings.SeverityMedium || parsed.Findings[0].Location.StartLine != 7 {
		t.Fatalf("unexpected zizmor finding: %+v", parsed)
	}
	clean := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"zizmor"}},"invocations":[{"executionSuccessful":true}],"results":[]}]}`
	result, err := ParseScannerOutput("scanner.zizmor", []byte(clean))
	if err != nil || len(result.Findings) != 0 {
		t.Fatalf("clean SARIF: %+v %v", result, err)
	}
}

func TestZizmorRejectsIncompleteSARIFAndConfig(t *testing.T) {
	for _, raw := range []string{
		`{}`,
		`{"version":"2.1.0","runs":[]}`,
		`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"other"}},"invocations":[{"executionSuccessful":true}],"results":[]}]}`,
		`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"zizmor"}},"invocations":[{"executionSuccessful":false}],"results":[]}]}`,
		`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"zizmor"}},"invocations":[{"executionSuccessful":true}],"results":[{}]}]}`,
	} {
		if _, err := ParseScannerOutput("scanner.zizmor", []byte(raw)); err == nil {
			t.Fatalf("malformed SARIF accepted: %s", raw)
		}
	}
	scanner := NewScanner("scanner.zizmor", "zizmor")
	if err := scanner.Validate(json.RawMessage(`{"ghToken":"untrusted"}`)); err == nil {
		t.Fatal("unsupported zizmor configuration accepted")
	}
	args, err := scanner.args(".", nil, nil)
	if err != nil || !reflect.DeepEqual(args, []string{"--offline", "--format", "sarif", "--no-exit-codes", "--no-progress", "--strict-collection", "--no-config", "."}) {
		t.Fatalf("unsafe zizmor args: %v %v", args, err)
	}
}

func TestZizmorExecuteFakeAndMissingTool(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX fake executable")
	}
	dir := t.TempDir()
	tool := filepath.Join(dir, "zizmor")
	script := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'zizmor 1.33.1'; exit 0; fi\nprintf '%s' '" + zizmorSARIF + "'\n"
	if err := os.WriteFile(tool, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	scanner := NewScanner("scanner.zizmor", "zizmor")
	result, err := scanner.Execute(context.Background(), Request{Target: dir, Config: json.RawMessage(`{}`), MaxOutput: 1 << 20})
	if err != nil || len(result.Findings.Findings) != 1 || result.Version != "zizmor 1.33.1" {
		t.Fatalf("fake zizmor result=%+v err=%v", result, err)
	}
	if strings.Contains(string(result.Raw), "sensitive marker") {
		t.Fatal("raw artifact contains source excerpt")
	}
	if err := os.WriteFile(tool, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := scanner.Execute(context.Background(), Request{Target: dir, Config: json.RawMessage(`{}`)}); err == nil {
		t.Fatal("scanner failure accepted as clean")
	}
	for _, output := range []string{"", "not JSON", `{}`} {
		if err := os.WriteFile(tool, []byte("#!/bin/sh\nprintf '%s' '"+output+"'\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := scanner.Execute(context.Background(), Request{Target: dir, Config: json.RawMessage(`{}`)}); err == nil {
			t.Fatalf("invalid output accepted as clean: %q", output)
		}
	}
	missing := NewScanner("scanner.zizmor", "caphe-definitely-missing-zizmor")
	if _, err := missing.Execute(context.Background(), Request{Target: dir, Config: json.RawMessage(`{}`)}); err == nil {
		t.Fatal("missing scanner fabricated a result")
	}
}

func TestRealZizmorOfflineFixture(t *testing.T) {
	binary := os.Getenv("CAPHE_TEST_ZIZMOR_BIN")
	if binary == "" {
		t.Skip("set CAPHE_TEST_ZIZMOR_BIN to a pinned zizmor executable")
	}
	root := t.TempDir()
	workflows := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(workflows, 0o700); err != nil {
		t.Fatal(err)
	}
	fixture := "name: Test\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hello\n"
	if err := os.WriteFile(filepath.Join(workflows, "ci.yml"), []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	scanner := NewScanner("scanner.zizmor", binary)
	result, err := scanner.Execute(context.Background(), Request{Target: root, Config: json.RawMessage(`{}`), MaxOutput: 1 << 20})
	if err != nil || len(result.Raw) == 0 {
		t.Fatalf("real zizmor fixture failed: %v", err)
	}
}
