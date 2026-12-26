package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/inference"
	"gopkg.in/yaml.v3"
)

func TestStandaloneRulePack(t *testing.T) {
	rulesPath := filepath.Join("..", "..", "internal", "standalone", "payload", "rules.yaml")
	data, err := os.ReadFile(rulesPath)
	if err != nil {
		t.Fatal(err)
	}
	var pack struct {
		Rules []struct {
			ID        string   `yaml:"id"`
			Languages []string `yaml:"languages"`
		} `yaml:"rules"`
	}
	if err := yaml.Unmarshal(data, &pack); err != nil {
		t.Fatal(err)
	}
	if len(pack.Rules) != 4 {
		t.Fatalf("expected four reviewed rules, got %d", len(pack.Rules))
	}
	seen := map[string]bool{}
	for _, rule := range pack.Rules {
		if !strings.HasPrefix(rule.ID, "caphe.") || len(rule.Languages) != 1 || seen[rule.ID] {
			t.Fatalf("invalid or duplicate standalone rule: %+v", rule)
		}
		seen[rule.ID] = true
	}
	bin := os.Getenv("CAPHE_TEST_OPENGREP_BIN")
	if bin == "" {
		t.Skip("set CAPHE_TEST_OPENGREP_BIN to the pinned Opengrep 2.2.0 binary for fixture verification")
	}
	version, err := exec.Command(bin, "--version").Output()
	if err != nil || strings.TrimSpace(string(version)) != "2.2.0" {
		t.Fatalf("rule fixtures require pinned Opengrep 2.2.0: version=%q err=%v", version, err)
	}
	fixtureDir := filepath.Join("..", "..", "tests", "fixtures", "standalone-rules")
	output, err := exec.Command(bin, "scan", "--json", "--no-git-ignore", "--config", rulesPath, fixtureDir).Output()
	if err != nil {
		t.Fatal(err)
	}
	var scan struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
		} `json:"results"`
		Errors []json.RawMessage `json:"errors"`
	}
	if err := json.Unmarshal(output, &scan); err != nil {
		t.Fatal(err)
	}
	if len(scan.Errors) > 0 {
		t.Fatalf("Opengrep reported %d rule or scan errors", len(scan.Errors))
	}
	got := make([]string, 0, len(scan.Results))
	for _, result := range scan.Results {
		if strings.Contains(result.Path, "negative") {
			t.Fatalf("negative fixture matched: %s %s", result.CheckID, result.Path)
		}
		index := strings.LastIndex(result.CheckID, "caphe.")
		if index < 0 {
			t.Fatalf("unexpected rule ID %q", result.CheckID)
		}
		got = append(got, strings.TrimPrefix(result.CheckID[index:], "caphe.")+":"+filepath.Base(result.Path))
	}
	sort.Strings(got)
	want := []string{"go.shell-command:positive.go", "go.tls-verification-disabled:positive.go", "javascript.tls-verification-disabled:positive.js", "python.shell-command:positive.py"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("fixture findings = %v; want %v", got, want)
	}
}

func TestPinnedStandaloneAssets(t *testing.T) {
	if "sha256:"+modelSHA != inference.DefaultModelDigest || modelURL != inference.DefaultModelURL {
		t.Fatal("standalone model pin differs from the CLI default")
	}
	hexDigest := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for _, target := range []string{"darwin/amd64", "darwin/arm64", "linux/amd64", "linux/arm64"} {
		assets := pins[target]
		for _, name := range []string{"opengrep", "syft", "grype", "gitleaks", "poutine"} {
			asset, ok := assets[name]
			if !ok || asset.Version == "" || asset.Name != name || !strings.HasPrefix(asset.URL, "https://") || !hexDigest.MatchString(asset.SHA256) {
				t.Fatalf("%s %s lacks a fixed HTTPS release and digest: %+v", target, name, asset)
			}
			if strings.Contains(asset.URL, "/latest/") || strings.Contains(asset.URL, "/main/") {
				t.Fatalf("%s %s uses a floating release", target, name)
			}
		}
	}
}

func TestSelectDatabaseRejectsStaleOrUnsafeSnapshot(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	for _, row := range []string{
		`{"status":"active","schemaVersion":"v6.1.11","built":"2026-12-16T00:00:00Z","path":"vulnerability-db_v6.1.11_2026-12-16.tar.zst","checksum":"sha256:` + strings.Repeat("a", 64) + `"}`,
		`{"status":"active","schemaVersion":"v6.1.11","built":"2026-12-22T06:00:00Z","path":"../vulnerability-db_v6.tar.zst","checksum":"sha256:` + strings.Repeat("a", 64) + `"}`,
	} {
		if _, _, err := selectDatabase([]byte("["+row+"]"), now); err == nil {
			t.Fatal("unsafe database selection was accepted")
		}
	}
}
