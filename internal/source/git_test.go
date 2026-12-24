package source

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPrepareGitTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fake Git executable")
	}
	const commit = "0123456789abcdef0123456789abcdef01234567"
	bin := t.TempDir()
	script := "#!/bin/sh\ncase \"$1\" in\n  ls-remote) printf '" + commit + "\\tHEAD\\n' ;;\n  checkout) printf 'source' > source.txt ;;\n  rev-parse) echo " + commit + " ;;\n  *) exit 0 ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	prepared, err := PrepareContextWithLimits(context.Background(), "https://example.com/repo.git", "", Limits{MaxFiles: 1, MaxExpandedBytes: 10})
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Display != "https://example.com/repo.git@"+commit {
		t.Fatalf("display = %q", prepared.Display)
	}
	if _, err := os.Stat(filepath.Join(prepared.Path, "source.txt")); err != nil {
		t.Fatal(err)
	}
	if err := prepared.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(prepared.Path); !os.IsNotExist(err) {
		t.Fatalf("temporary checkout was not removed: %v", err)
	}
	_, err = PrepareContextWithLimits(context.Background(), "https://example.com/repo.git", commit, Limits{MaxFiles: 1, MaxExpandedBytes: 3})
	if err == nil || !strings.Contains(err.Error(), "byte limit") {
		t.Fatalf("expected snapshot limit error, got %v", err)
	}
}

func TestPrepareGitRejectsUnsafeTargets(t *testing.T) {
	for _, target := range []string{"http://example.com/repo.git", "https://user:password@example.com/repo.git", "https://example.com/repo.git?token=x", "https://example.com/repo.git#main"} {
		if _, err := PrepareContextWithLimits(context.Background(), target, "", DefaultLimits()); err == nil {
			t.Errorf("accepted %q", target)
		}
	}
	if _, err := PrepareContextWithLimits(context.Background(), ".", "main", DefaultLimits()); err == nil {
		t.Fatal("accepted a Git ref for a local directory")
	}
	if _, err := PrepareContextWithLimits(context.Background(), "https://example.com/repo.git", "main", DefaultLimits()); err == nil {
		t.Fatal("accepted a mutable Git ref")
	}
}
