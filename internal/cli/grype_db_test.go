package cli

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestGrypeDatabaseReadinessAndRepair(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fake Grype executable")
	}
	bin := t.TempDir()
	marker := filepath.Join(bin, "updated")
	script := "#!/bin/sh\nif [ \"$1\" != db ]; then exit 2; fi\ncase \"$2\" in\n status) if [ -f \"$CAPHE_TEST_GRYPE_DB\" ]; then echo '{\"valid\":true,\"built\":\"2026-12-20T00:00:00Z\"}'; else echo '{\"valid\":false,\"error\":\"database missing\"}'; exit 1; fi ;;\n update) touch \"$CAPHE_TEST_GRYPE_DB\" ;;\n *) exit 2 ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(bin, "grype"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CAPHE_TEST_GRYPE_DB", marker)
	if status := inspectGrypeDatabase(context.Background()); !status.Available || status.Valid || status.Error != "database missing" {
		t.Fatalf("missing database status = %+v", status)
	}
	if err := ensureGrypeDatabase(context.Background()); err != nil {
		t.Fatal(err)
	}
	if status := inspectGrypeDatabase(context.Background()); !status.Valid {
		t.Fatalf("updated database status = %+v", status)
	}
	if err := ensureGrypeDatabase(context.Background()); err != nil {
		t.Fatal(err)
	}
	suggestions := suggestionText(doctorSuggestions(nil, inferenceReport{RuntimeAvailable: true}, grypeDatabaseReport{Available: true, Error: "database missing"}))
	if !strings.Contains(suggestions, "grype db update") {
		t.Fatalf("missing database repair suggestion: %s", suggestions)
	}
}
