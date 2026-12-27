package main

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/inference"
	"github.com/andrew-ships-stuff/caphe/internal/rulepack"
)

func TestStandaloneRulePack(t *testing.T) {
	core, err := rulepack.Resolve("caphe:rules-core")
	if err != nil {
		t.Fatal(err)
	}
	got := ruleAsset{asset: asset{Version: core.Version, URL: "caphe:rules-core", SHA256: strings.TrimPrefix(core.Digest, "sha256:"), Name: "core.yaml"}, RuleCount: core.RuleCount, EngineVersion: core.EngineVersion}
	if got.SHA256 == "" || got.RuleCount == 0 || got.EngineVersion != "2.2.0" || got.URL != "caphe:rules-core" {
		t.Fatalf("invalid standalone core manifest: %+v", got)
	}
	encoded, err := json.Marshal(bundle{Rules: got})
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Rules struct {
			Version       string `json:"version"`
			SHA256        string `json:"sha256"`
			RuleCount     int    `json:"ruleCount"`
			EngineVersion string `json:"engineVersion"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(encoded, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Rules.Version != core.Version || manifest.Rules.SHA256 != got.SHA256 || manifest.Rules.RuleCount != core.RuleCount || manifest.Rules.EngineVersion != core.EngineVersion {
		t.Fatalf("standalone manifest lost core identity: %s", encoded)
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
