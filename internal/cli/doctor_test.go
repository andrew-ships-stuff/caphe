package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/andrew-ships-stuff/caphe/internal/adapters"
)

func TestLocalAIStatusReportsDefaultAndSavedPreference(t *testing.T) {
	t.Setenv("CAPHE_LLAMA_SERVER", "/missing-cpu-runtime")
	a := &app{dataDir: t.TempDir()}
	status, err := a.localAIStatus()
	if err != nil || status["enabled"] != true || status["managed"] != true || status["available"] != false {
		t.Fatalf("default status: %v %v", status, err)
	}
	if err := a.saveSettings(userSettings{Configured: true, AIEnabled: false}); err != nil {
		t.Fatal(err)
	}
	status, err = a.localAIStatus()
	if err != nil || status["enabled"] != false {
		t.Fatalf("saved opt-out ignored: %v %v", status, err)
	}
}

func TestDoctorSuggestionsOfferManagedFixAndDayOneAudit(t *testing.T) {
	tools := []adapters.ToolInfo{
		{ID: "scanner.gitleaks", Error: "not found"},
		{ID: "scanner.opengrep", Available: true},
	}
	suggestions := doctorSuggestions(tools, inferenceReport{}, grypeDatabaseReport{})
	text := suggestionText(suggestions)
	for _, wanted := range []string{"caphe doctor --fix", "caphe audit .", "caphe results findings list", "--ai-serve", dogfoodModelDigest} {
		if !strings.Contains(text, wanted) {
			t.Fatalf("suggestions missing %q: %s", wanted, text)
		}
	}
}

func TestOpengrepUsesManagedInstaller(t *testing.T) {
	if got := managedScannerTools["scanner.opengrep"]; got != "opengrep" {
		t.Fatalf("Opengrep installer = %q", got)
	}
	suggestions := doctorSuggestions([]adapters.ToolInfo{{ID: "scanner.opengrep", Error: "not found"}}, inferenceReport{RuntimeAvailable: true})
	text := suggestionText(suggestions)
	if !strings.Contains(text, "caphe doctor --fix") || strings.Contains(text, "open https://github.com/opengrep/opengrep/releases") {
		t.Fatalf("unexpected Opengrep repair guidance: %s", text)
	}
}

func TestManagedScannerToolPlatformAvailability(t *testing.T) {
	if got := managedScannerTool("scanner.zizmor"); runtime.GOOS != "windows" || runtime.GOARCH == "amd64" {
		if got != "zizmor" {
			t.Fatalf("zizmor managed tool = %q", got)
		}
	} else if got != "" {
		t.Fatalf("unsupported Windows/arm64 zizmor managed tool = %q", got)
	}
	if runtime.GOOS == "windows" && managedScannerTool("scanner.poutine") != "" {
		t.Fatal("Poutine has no pinned Windows asset")
	}
}

func TestManagedToolBinHonorsOverride(t *testing.T) {
	t.Setenv("CAPHE_TOOL_BIN", "/tmp/caphe-tools")
	if got := managedToolBin(); got != "/tmp/caphe-tools" {
		t.Fatalf("managedToolBin = %q", got)
	}
}

func TestFindManagedInstallerFromRepository(t *testing.T) {
	path, err := findManagedInstaller()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(filepath.ToSlash(path), "scripts/"+managedInstallerName()) {
		t.Fatalf("unexpected installer: %s", path)
	}
}

func TestManagedInstallerCommand(t *testing.T) {
	name, args := managedInstallerCommand("/tmp/installer", "/tmp/tools", []string{"gitleaks", "zizmor"})
	joined := strings.Join(args, " ")
	if runtime.GOOS == "windows" {
		if name != "powershell.exe" && !strings.HasSuffix(strings.ToLower(name), "pwsh.exe") || !strings.Contains(joined, "-File /tmp/installer -BinDir /tmp/tools -Tools gitleaks,zizmor") {
			t.Fatalf("Windows installer command = %q %q", name, joined)
		}
	} else if name != "bash" || !strings.Contains(joined, "--bin-dir /tmp/tools --tools gitleaks,zizmor") {
		t.Fatalf("POSIX installer command = %q %q", name, joined)
	}
}

func TestFindManagedInstallerHonorsOverride(t *testing.T) {
	installer := filepath.Join(t.TempDir(), "install-tools.sh")
	if err := os.WriteFile(installer, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAPHE_INSTALLER", installer)
	got, err := findManagedInstaller()
	if err != nil {
		t.Fatal(err)
	}
	if got != installer {
		t.Fatalf("installer = %q, want %q", got, installer)
	}
}

func TestAddManagedToolsToPath(t *testing.T) {
	binDir := t.TempDir()
	t.Setenv("CAPHE_TOOL_BIN", binDir)
	t.Setenv("PATH", "/usr/bin")
	a := &app{}
	a.addManagedToolsToPath()
	if got := os.Getenv("PATH"); !strings.HasSuffix(got, string(os.PathListSeparator)+binDir) {
		t.Fatalf("PATH = %q, want managed directory appended", got)
	}
}

func suggestionText(suggestions []doctorSuggestion) string {
	var builder strings.Builder
	for _, suggestion := range suggestions {
		builder.WriteString(suggestion.Title)
		builder.WriteString(suggestion.Reason)
		builder.WriteString(strings.Join(suggestion.Commands, "\n"))
	}
	return builder.String()
}

func TestDoctorSuggestionsWithoutDatabaseReport(t *testing.T) {
	suggestions := doctorSuggestions(nil, inferenceReport{RuntimeAvailable: true})
	if !strings.Contains(suggestionText(suggestions), "caphe audit .") {
		t.Fatal("doctor suggestions omitted the first audit")
	}
}
