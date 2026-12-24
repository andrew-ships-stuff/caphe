package main

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/inference"
)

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
