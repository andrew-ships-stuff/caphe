//go:build standalone

package standalone

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/native"
	"github.com/andrew-ships-stuff/caphe/internal/rulepack"
)

//go:embed payload/*.archive payload/model.gguf payload/manifest.json
var payload embed.FS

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

type manifest struct {
	Target   string           `json:"target"`
	Tools    map[string]asset `json:"tools"`
	Runtime  asset            `json:"runtime"`
	Rules    ruleAsset        `json:"rules"`
	Model    asset            `json:"model"`
	Database asset            `json:"database"`
	DBBuilt  string           `json:"dbBuilt"`
}

var mu sync.Mutex

func readManifest() (manifest, error) {
	data, err := payload.ReadFile("payload/manifest.json")
	if err != nil {
		return manifest{}, err
	}
	var value manifest
	if err := json.Unmarshal(data, &value); err != nil {
		return manifest{}, err
	}
	if value.Target != runtime.GOOS+"/"+runtime.GOARCH {
		return manifest{}, fmt.Errorf("standalone payload target %s does not match %s/%s", value.Target, runtime.GOOS, runtime.GOARCH)
	}
	return value, nil
}

func Available() bool { return true }

func DatabaseBuilt() string {
	value, err := readManifest()
	if err != nil {
		return ""
	}
	return value.DBBuilt
}

func Tool(name string) (string, error) {
	value, err := readManifest()
	if err != nil {
		return "", err
	}
	pin, ok := value.Tools[name]
	if !ok {
		return "", nil
	}
	archive, err := payload.ReadFile("payload/" + name + ".archive")
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(archive)
	if hex.EncodeToString(hash[:]) != pin.SHA256 {
		return "", fmt.Errorf("embedded %s archive digest mismatch", name)
	}
	var executable []byte
	if name == "opengrep" {
		executable = archive
	} else {
		files, err := native.Unpack(archive, pin.URL)
		if err != nil {
			return "", err
		}
		for filename, body := range files {
			if filepath.Base(filename) == name {
				executable = body
				break
			}
		}
	}
	if len(executable) == 0 {
		return "", fmt.Errorf("embedded %s executable missing", name)
	}
	binaryHash := sha256.Sum256(executable)
	path := filepath.Join(cacheDir(), name+"-"+pin.SHA256[:16], name)
	mu.Lock()
	defer mu.Unlock()
	if err := writeVerified(path, bytes.NewReader(executable), hex.EncodeToString(binaryHash[:]), 0o700); err != nil {
		return "", err
	}
	return path, nil
}

func Rules() (string, error) {
	value, err := readManifest()
	if err != nil {
		return "", err
	}
	path, pack, err := rulepack.Extract("caphe:rules-core")
	if err != nil {
		return "", err
	}
	if value.Rules.URL != "caphe:rules-core" || value.Rules.SHA256 != strings.TrimPrefix(pack.Digest, "sha256:") || value.Rules.Version != pack.Version || value.Rules.RuleCount != pack.RuleCount || value.Rules.EngineVersion != pack.EngineVersion {
		return "", fmt.Errorf("standalone rule manifest does not match embedded core pack")
	}
	return path, nil
}

func PoutineConfig() (string, error) {
	data := []byte("disableVersionCheck: true\nignoreForks: true\nskip: []\n")
	hash := sha256.Sum256(data)
	path := filepath.Join(cacheDir(), "poutine-"+hex.EncodeToString(hash[:8])+".yaml")
	mu.Lock()
	defer mu.Unlock()
	if err := writeVerified(path, bytes.NewReader(data), hex.EncodeToString(hash[:]), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func EnsureModel(cache, digest string) (string, error) {
	if digest != ModelDigest {
		return "", nil
	}
	value, err := readManifest()
	if err != nil {
		return "", err
	}
	if value.Model.SHA256 != strings.TrimPrefix(digest, "sha256:") {
		return "", fmt.Errorf("embedded model digest does not match default")
	}
	path := filepath.Join(cache, value.Model.SHA256+".gguf")
	mu.Lock()
	defer mu.Unlock()
	if verifyFile(path, value.Model.SHA256) {
		return path, nil
	}
	reader, err := payload.Open("payload/model.gguf")
	if err != nil {
		return "", err
	}
	defer reader.Close()
	if err := writeVerified(path, reader, value.Model.SHA256, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func GrypeEnv() []string {
	return []string{
		"GRYPE_DB_CACHE_DIR=" + filepath.Join(cacheDir(), "grype-db"),
		"GRYPE_DB_AUTO_UPDATE=false",
		"GRYPE_DB_REQUIRE_UPDATE_CHECK=false",
		"GRYPE_DB_VALIDATE_AGE=true",
		"GRYPE_CHECK_FOR_APP_UPDATE=false",
	}
}

func EnsureGrypeDB(ctx context.Context, binary string) error {
	value, err := readManifest()
	if err != nil {
		return err
	}
	mu.Lock()
	defer mu.Unlock()
	dir := filepath.Join(cacheDir(), "grype-db")
	marker := filepath.Join(dir, "standalone-"+value.Database.SHA256[:16]+".installed")
	if _, err := os.Stat(marker); err == nil {
		if _, err := os.Stat(filepath.Join(dir, "6", "vulnerability.db")); err == nil {
			return nil
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	reader, err := payload.Open("payload/grype-db.archive")
	if err != nil {
		return err
	}
	defer reader.Close()
	archive := filepath.Join(dir, "standalone-"+value.Database.SHA256[:16]+".tar.zst")
	if err := writeVerified(archive, reader, value.Database.SHA256, 0o600); err != nil {
		return err
	}
	defer os.Remove(archive)
	importCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	command := exec.CommandContext(importCtx, binary, "db", "import", archive)
	command.Env = append(os.Environ(), GrypeEnv()...)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("import standalone Grype database: %w: %s", err, string(output))
	}
	return os.WriteFile(marker, []byte(value.DBBuilt+"\n"), 0o600)
}

func UpdateGrypeDB(ctx context.Context) error {
	binary, err := Tool("grype")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(cacheDir(), "grype-db"), 0o700); err != nil {
		return err
	}
	updateCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	command := exec.CommandContext(updateCtx, binary, "db", "update")
	command.Env = append(os.Environ(), GrypeEnv()...)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("update Grype database: %w: %s", err, string(output))
	}
	return nil
}
