package rulepack

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestEmbeddedPacks(t *testing.T) {
	for _, name := range []string{"core", "go", "python", "javascript", "typescript", "infrastructure", "experimental"} {
		pack, err := Resolve("caphe:rules-" + name)
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(pack.Bytes)
		if pack.Digest != "sha256:"+hex.EncodeToString(hash[:]) || pack.EngineVersion != "2.2.0" || pack.Version != "1.2.0" {
			t.Fatalf("%s identity mismatch: %+v", name, pack)
		}
		var parsed struct {
			Rules []struct {
				ID string `yaml:"id"`
			} `yaml:"rules"`
		}
		if err := yaml.Unmarshal(pack.Bytes, &parsed); err != nil || len(parsed.Rules) != pack.RuleCount {
			t.Fatalf("%s rule count or syntax mismatch: %v", name, err)
		}
		seen := map[string]bool{}
		for _, rule := range parsed.Rules {
			if !strings.HasPrefix(rule.ID, "caphe.") || seen[rule.ID] {
				t.Fatalf("%s duplicate or invalid ID %s", name, rule.ID)
			}
			seen[rule.ID] = true
		}
	}
	if _, err := Resolve("caphe:rules-missing"); err == nil {
		t.Fatal("unknown pack accepted")
	}
	if _, err := Resolve("p/security-audit"); err == nil {
		t.Fatal("remote preset accepted as bundled pack")
	}
}

func TestCppRulesExcludeCFiles(t *testing.T) {
	for _, name := range []string{"core", "experimental"} {
		pack, err := Resolve("caphe:rules-" + name)
		if err != nil {
			t.Fatal(err)
		}
		var parsed struct {
			Rules []struct {
				ID        string   `yaml:"id"`
				Languages []string `yaml:"languages"`
				Paths     struct {
					Exclude []string `yaml:"exclude"`
				} `yaml:"paths"`
			} `yaml:"rules"`
		}
		if err := yaml.Unmarshal(pack.Bytes, &parsed); err != nil {
			t.Fatal(err)
		}
		for _, rule := range parsed.Rules {
			if slices.Contains(rule.Languages, "cpp") && !slices.Contains(rule.Paths.Exclude, "*.c") {
				t.Errorf("%s: C++ rule %s can also scan C fixtures", name, rule.ID)
			}
		}
	}
}

func TestExtractRepairsChangedCache(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	path, pack, err := Extract("caphe:rules-core")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	path2, _, err := Extract("caphe:rules-core")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path2)
	if err != nil || !bytes.Equal(data, pack.Bytes) {
		t.Fatalf("extraction did not repair changed bytes: %v", err)
	}
}

type scanResult struct {
	Version string `json:"version"`
	Results []struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Start   struct {
			Line int `json:"line"`
		} `json:"start"`
		End struct {
			Line int `json:"line"`
		} `json:"end"`
	} `json:"results"`
	Errors       []json.RawMessage `json:"errors"`
	SkippedRules []json.RawMessage `json:"skipped_rules"`
	Paths        struct {
		Scanned []string `json:"scanned"`
	} `json:"paths"`
}

func runScan(t *testing.T, bin, pack, target string) scanResult {
	t.Helper()
	cmd := exec.Command(bin, "scan", "--json", "--no-git-ignore", "--config", pack, target)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("Opengrep failed: %v: %s", err, stderr.String())
	}
	var scan scanResult
	if err := json.Unmarshal(output, &scan); err != nil {
		t.Fatalf("Opengrep returned invalid JSON: %v: %s", err, output)
	}
	if scan.Version != "2.2.0" || len(scan.Errors) != 0 || len(scan.SkippedRules) != 0 {
		t.Fatalf("incomplete scan: version=%q errors=%s skipped=%s stderr=%s", scan.Version, scan.Errors, scan.SkippedRules, stderr.String())
	}
	return scan
}

func pinnedEngine(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("CAPHE_TEST_OPENGREP_BIN")
	if bin == "" {
		t.Skip("set CAPHE_TEST_OPENGREP_BIN to pinned Opengrep 2.2.0 for real rule fixtures")
	}
	version, err := exec.Command(bin, "--version").Output()
	if err != nil || strings.TrimSpace(string(version)) != "2.2.0" {
		t.Fatalf("expected pinned Opengrep 2.2.0, got %q: %v", version, err)
	}
	return bin
}

func TestRealRuleFixtures(t *testing.T) {
	bin := pinnedEngine(t)
	for _, group := range []string{"core", "infrastructure", "experimental"} {
		t.Run(group, func(t *testing.T) {
			pack, err := Resolve("caphe:rules-" + group)
			if err != nil {
				t.Fatal(err)
			}
			packPath := filepath.Join("packs", group+".yaml")
			target := filepath.Join("..", "..", "tests", "fixtures", "rules", group)
			scan := runScan(t, bin, packPath, target)
			if len(scan.Paths.Scanned) != pack.RuleCount*2 || len(scan.Results) != pack.RuleCount {
				findings := make([]string, 0, len(scan.Results))
				for _, result := range scan.Results {
					findings = append(findings, result.CheckID+":"+filepath.Base(result.Path))
				}
				t.Fatalf("expected %d scanned files and %d findings; got %d and %d: %v", pack.RuleCount*2, pack.RuleCount, len(scan.Paths.Scanned), len(scan.Results), findings)
			}
			expected := map[string][2]int{}
			err = filepath.WalkDir(filepath.Join("..", "..", "rules", group), func(path string, entry os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if entry.IsDir() {
					return nil
				}
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				var src struct {
					Rules []struct {
						ID       string `yaml:"id"`
						Metadata struct {
							Fixtures struct {
								Positive          string `yaml:"positive"`
								Negative          string `yaml:"negative"`
								ExpectedStartLine int    `yaml:"expected_start_line"`
								ExpectedEndLine   int    `yaml:"expected_end_line"`
							} `yaml:"fixtures"`
						} `yaml:"metadata"`
					} `yaml:"rules"`
				}
				if err := yaml.Unmarshal(data, &src); err != nil {
					return err
				}
				expected[src.Rules[0].ID+":"+filepath.Base(src.Rules[0].Metadata.Fixtures.Positive)] = [2]int{src.Rules[0].Metadata.Fixtures.ExpectedStartLine, src.Rules[0].Metadata.Fixtures.ExpectedEndLine}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			seen := map[string]bool{}
			for _, result := range scan.Results {
				if strings.Contains(result.Path, "negative") || !strings.Contains(result.CheckID, "caphe.") {
					t.Fatalf("unexpected or invalid finding: %+v", result)
				}
				id := result.CheckID[strings.LastIndex(result.CheckID, "caphe."):]
				key := id + ":" + filepath.Base(result.Path)
				if lines, ok := expected[key]; !ok || lines != [2]int{result.Start.Line, result.End.Line} || seen[key] {
					t.Fatalf("unexpected finding %s at lines %d-%d", key, result.Start.Line, result.End.Line)
				}
				seen[key] = true
			}
			if len(seen) != len(expected) {
				t.Fatalf("found %d expected %d exact findings", len(seen), len(expected))
			}
		})
	}
}

func TestRealRegressionBaseline(t *testing.T) {
	bin := pinnedEngine(t)
	start := time.Now()
	scan := runScan(t, bin, filepath.Join("packs", "core.yaml"), filepath.Join("..", "..", "tests", "fixtures", "rules", "regression"))
	if elapsed := time.Since(start); elapsed > 30*time.Second {
		t.Fatalf("four-file regression scan took %s; baseline is 0.19 seconds on macOS arm64", elapsed)
	}
	if len(scan.Paths.Scanned) != 4 || len(scan.Results) != 6 {
		t.Fatalf("regression baseline changed: %d files, %d findings; want 4, 6", len(scan.Paths.Scanned), len(scan.Results))
	}
	want := map[string]string{
		"caphe.go.sql.query-concat":                          "sample.go",
		"caphe.go.tls-verification-disabled":                 "sample.go",
		"caphe.python.path-traversal.request-path-join-open": "sample.py",
		"caphe.python.shell-command":                         "sample.py",
		"caphe.javascript.injection.eval":                    "sample.js",
		"caphe.typescript.tls-verification-disabled":         "sample.ts",
	}
	for _, finding := range scan.Results {
		id := finding.CheckID[strings.LastIndex(finding.CheckID, "caphe."):]
		if want[id] != filepath.Base(finding.Path) {
			t.Fatalf("unexpected regression finding %s in %s", id, finding.Path)
		}
		delete(want, id)
	}
	if len(want) != 0 {
		t.Fatalf("missing regression findings: %v", want)
	}
}

func TestGeneratedPacksCurrent(t *testing.T) {
	cmd := exec.Command("go", "run", "./scripts/build-rulepacks", "--check")
	cmd.Dir = filepath.Join("..", "..")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generated rule packs differ from source: %v: %s", err, output)
	}
}
