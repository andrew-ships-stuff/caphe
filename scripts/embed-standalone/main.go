// Build-time preparation of the separately distributed standalone payload.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/native"
	"github.com/andrew-ships-stuff/caphe/internal/rulepack"
)

type asset struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Name    string `json:"name"`
}

type ruleAsset struct {
	asset
	RuleCount     int    `json:"ruleCount"`
	EngineVersion string `json:"engineVersion"`
}

type bundle struct {
	Target   string           `json:"target"`
	Tools    map[string]asset `json:"tools"`
	Runtime  asset            `json:"runtime"`
	Rules    ruleAsset        `json:"rules"`
	Model    asset            `json:"model"`
	Database asset            `json:"database"`
	DBBuilt  string           `json:"dbBuilt"`
}

const modelURL = "https://huggingface.co/bartowski/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/Qwen2.5-1.5B-Instruct-Q4_K_M.gguf"
const modelSHA = "1adf0b11065d8ad2e8123ea110d1ec956dab4ab038eab665614adba04b6c3370"

var pins = map[string]map[string]asset{
	"darwin/arm64": {
		"opengrep": {"v2.2.0", "https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_osx_arm64", "d7883ca87e3f6370cf3c86719ac478c688bbc91a6a959b52ed513b4e55f26618", "opengrep"},
		"syft":     {"1.57.1", "https://github.com/anchore/syft/releases/download/v1.57.1/syft_1.57.1_darwin_arm64.tar.gz", "e0a74a5d2688d1254b4e17b71f068a83215e3625f846265bf6614c7ba06f3a96", "syft"},
		"grype":    {"0.121.3", "https://github.com/anchore/grype/releases/download/v0.121.3/grype_0.121.3_darwin_arm64.tar.gz", "54336f2cd8cdee8b3d8ea83462561ff7fa9293498054c7c53a193db44bfea4c8", "grype"},
		"gitleaks": {"8.30.1", "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_darwin_arm64.tar.gz", "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5", "gitleaks"},
		"poutine":  {"1.1.4", "https://github.com/boostsecurityio/poutine/releases/download/v1.1.4/poutine_Darwin_arm64.tar.gz", "d96997fd5273afc344895924f99b41d111a85c107f34548c0777f12b769252df", "poutine"},
	},
	"darwin/amd64": {
		"opengrep": {"v2.2.0", "https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_osx_x86", "764387bef0eab6ce0ce211c4e7c515530a772c1bd08c28e6863963bbe77035fc", "opengrep"},
		"syft":     {"1.57.1", "https://github.com/anchore/syft/releases/download/v1.57.1/syft_1.57.1_darwin_amd64.tar.gz", "2355758c1142982a67b309604c5d75effdbe638a57c771979ea8fd1a16656abc", "syft"},
		"grype":    {"0.121.3", "https://github.com/anchore/grype/releases/download/v0.121.3/grype_0.121.3_darwin_amd64.tar.gz", "65bfb1b3b30d32e9dab156a60003c7146e619f649992be227bf09c9ccbf44f7e", "grype"},
		"gitleaks": {"8.30.1", "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_darwin_x64.tar.gz", "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709", "gitleaks"},
		"poutine":  {"1.1.4", "https://github.com/boostsecurityio/poutine/releases/download/v1.1.4/poutine_Darwin_x86_64.tar.gz", "44bd783bee3e4e46b1ae0c030c2bf242856d1db11c8f5cc7cc7db4dfc51fdde6", "poutine"},
	},
	"linux/arm64": {
		"opengrep": {"v2.2.0", "https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_aarch64", "135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca", "opengrep"},
		"syft":     {"1.57.1", "https://github.com/anchore/syft/releases/download/v1.57.1/syft_1.57.1_linux_arm64.tar.gz", "aa3d3e07344f590bcce8d31043b752daa76c8a56c2aa34ceeee63c6168152582", "syft"},
		"grype":    {"0.121.3", "https://github.com/anchore/grype/releases/download/v0.121.3/grype_0.121.3_linux_arm64.tar.gz", "b7815598d48da78bfd16f5b98ef28e1bb09c03d34fc8c3e350f99b6ccb3c7cba", "grype"},
		"gitleaks": {"8.30.1", "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_arm64.tar.gz", "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080", "gitleaks"},
		"poutine":  {"1.1.4", "https://github.com/boostsecurityio/poutine/releases/download/v1.1.4/poutine_Linux_arm64.tar.gz", "63e85668fc7d7d3c8ee0cb7f018b39a3285c40a1abfa2e0ddaa75421dde36aaf", "poutine"},
	},
	"linux/amd64": {
		"opengrep": {"v2.2.0", "https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_x86", "c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74", "opengrep"},
		"syft":     {"1.57.1", "https://github.com/anchore/syft/releases/download/v1.57.1/syft_1.57.1_linux_amd64.tar.gz", "bf52519eb57f675d47c07d43213cb6dff6449f3d6d1147ff6701ed91f44eef0c", "syft"},
		"grype":    {"0.121.3", "https://github.com/anchore/grype/releases/download/v0.121.3/grype_0.121.3_linux_amd64.tar.gz", "e9da18cc1429e786722e32161288103600efffd8e483c90761f90485bd1bec85", "grype"},
		"gitleaks": {"8.30.1", "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz", "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb", "gitleaks"},
		"poutine":  {"1.1.4", "https://github.com/boostsecurityio/poutine/releases/download/v1.1.4/poutine_Linux_x86_64.tar.gz", "c4eca321386bf0dd5d65d822b1836fb7ecefe1db926ab10f237a27b8eb69044b", "poutine"},
	},
}

func main() {
	target := flag.String("target", runtime.GOOS+"/"+runtime.GOARCH, "standalone OS/architecture")
	output := flag.String("output", "internal/standalone/payload", "generated payload directory")
	flag.Parse()
	if err := run(*target, *output); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(target, output string) error {
	tools, ok := pins[target]
	if !ok {
		return fmt.Errorf("unsupported standalone target %s", target)
	}
	if err := os.MkdirAll(output, 0o700); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	manifest := bundle{Target: target, Tools: tools, Model: asset{"Qwen2.5-1.5B-Instruct-Q4_K_M", modelURL, modelSHA, "model.gguf"}}
	llama := native.Assets[target]
	manifest.Runtime = asset{native.Version, "https://github.com/ggml-org/llama.cpp/releases/download/" + native.Version + "/" + llama.Name, llama.SHA256, llama.Name}
	rules, err := rulepack.Resolve("caphe:rules-core")
	if err != nil {
		return err
	}
	manifest.Rules = ruleAsset{asset: asset{Version: rules.Version, URL: "caphe:rules-core", SHA256: strings.TrimPrefix(rules.Digest, "sha256:"), Name: "core.yaml"}, RuleCount: rules.RuleCount, EngineVersion: rules.EngineVersion}
	for tool, pin := range tools {
		if err := download(ctx, pin, filepath.Join(output, tool+".archive")); err != nil {
			return fmt.Errorf("%s: %w", tool, err)
		}
	}
	if err := download(ctx, manifest.Model, filepath.Join(output, "model.gguf")); err != nil {
		return fmt.Errorf("model: %w", err)
	}
	grypePath := filepath.Join(output, "grype.archive")
	if target != runtime.GOOS+"/"+runtime.GOARCH {
		hostPin, ok := pins[runtime.GOOS+"/"+runtime.GOARCH]["grype"]
		if !ok {
			return errors.New("database discovery requires a supported host")
		}
		grypePath = filepath.Join(output, "host-grype.archive")
		if err := download(ctx, hostPin, grypePath); err != nil {
			return err
		}
		defer os.Remove(grypePath)
	}
	db, built, err := currentDatabase(ctx, grypePath, output)
	if err != nil {
		return err
	}
	manifest.Database, manifest.DBBuilt = db, built
	if err := download(ctx, db, filepath.Join(output, "grype-db.archive")); err != nil {
		return fmt.Errorf("grype database: %w", err)
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(output, "manifest.json"), append(data, '\n'), 0o600)
}

func download(ctx context.Context, pin asset, path string) error {
	if match(path, pin.SHA256) == nil {
		return nil
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, pin.URL, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 20 * time.Minute}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d for %s", response.StatusCode, pin.URL)
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".asset-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(file, hash), io.LimitReader(response.Body, 2<<30)); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != pin.SHA256 {
		return fmt.Errorf("digest mismatch for %s: got %s", pin.URL, got)
	}
	return os.Rename(file.Name(), path)
}

func match(path, expected string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != expected {
		return errors.New("digest mismatch")
	}
	return nil
}

func currentDatabase(ctx context.Context, archive, output string) (asset, string, error) {
	// Grype itself selects the active database compatible with its pinned schema.
	binary := filepath.Join(output, "grype-host")
	data, err := os.ReadFile(archive)
	if err != nil {
		return asset{}, "", err
	}
	files, err := native.Unpack(data, "grype.tar.gz")
	if err != nil {
		return asset{}, "", err
	}
	for name, body := range files {
		if filepath.Base(name) == "grype" {
			if err := os.WriteFile(binary, body, 0o700); err != nil {
				return asset{}, "", err
			}
			break
		}
	}
	defer os.Remove(binary)
	command := exec.CommandContext(ctx, binary, "db", "list", "-o", "json")
	command.Env = append(os.Environ(), "GRYPE_CHECK_FOR_APP_UPDATE=false")
	out, err := command.Output()
	if err != nil {
		return asset{}, "", fmt.Errorf("grype db list: %w", err)
	}
	return selectDatabase(out, time.Now())
}

var databasePath = regexp.MustCompile(`^vulnerability-db_v6[0-9A-Za-z_.:\-]+\.tar\.zst$`)
var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func selectDatabase(out []byte, now time.Time) (asset, string, error) {
	var rows []struct{ Status, SchemaVersion, Built, Path, Checksum string }
	if err := json.Unmarshal(out, &rows); err != nil {
		return asset{}, "", err
	}
	for _, row := range rows {
		built, err := time.Parse(time.RFC3339, row.Built)
		if row.Status == "active" && strings.HasPrefix(row.SchemaVersion, "v6.") && digestPattern.MatchString(row.Checksum) && databasePath.MatchString(row.Path) && err == nil && now.Sub(built) >= 0 && now.Sub(built) <= 5*24*time.Hour {
			return asset{row.SchemaVersion, "https://grype.anchore.io/databases/v6/" + row.Path, strings.TrimPrefix(row.Checksum, "sha256:"), "grype-db.archive"}, row.Built, nil
		}
	}
	return asset{}, "", errors.New("no fresh compatible active Grype database")
}
