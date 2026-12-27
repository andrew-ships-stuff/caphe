package rulepack

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

//go:embed packs/*.yaml packs/manifest.json
var embedded embed.FS

type Pack struct {
	Name          string
	Version       string
	Digest        string
	RuleCount     int
	EngineVersion string
	Bytes         []byte
}

type manifest struct {
	Schema  int               `json:"schema"`
	Packs   []manifestPack    `json:"packs"`
	Aliases map[string]string `json:"aliases"`
}

type manifestPack struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Digest        string `json:"digest"`
	RuleCount     int    `json:"ruleCount"`
	EngineVersion string `json:"engineVersion"`
}

func Resolve(ref string) (Pack, error) {
	if !strings.HasPrefix(ref, "caphe:rules-") {
		return Pack{}, fmt.Errorf("not a bundled rule pack reference: %q", ref)
	}
	name := strings.TrimPrefix(ref, "caphe:rules-")
	data, err := embedded.ReadFile("packs/manifest.json")
	if err != nil {
		return Pack{}, err
	}
	var m manifest
	if err := json.Unmarshal(data, &m); err != nil || m.Schema != 1 {
		return Pack{}, fmt.Errorf("invalid embedded rule pack manifest")
	}
	for _, entry := range m.Packs {
		if entry.Name != name {
			continue
		}
		body, err := embedded.ReadFile("packs/" + name + ".yaml")
		if err != nil {
			return Pack{}, err
		}
		hash := sha256.Sum256(body)
		if "sha256:"+hex.EncodeToString(hash[:]) != entry.Digest || entry.RuleCount < 1 || entry.Version == "" || entry.EngineVersion == "" {
			return Pack{}, fmt.Errorf("embedded rule pack %s metadata or digest mismatch", name)
		}
		return Pack{Name: name, Version: entry.Version, Digest: entry.Digest, RuleCount: entry.RuleCount, EngineVersion: entry.EngineVersion, Bytes: body}, nil
	}
	return Pack{}, fmt.Errorf("unknown bundled rule pack %q", ref)
}

func Core() (Pack, error) { return Resolve("caphe:rules-core") }

func Aliases() (map[string]string, error) {
	data, err := embedded.ReadFile("packs/manifest.json")
	if err != nil {
		return nil, err
	}
	var m manifest
	if err := json.Unmarshal(data, &m); err != nil || m.Schema != 1 {
		return nil, fmt.Errorf("invalid embedded rule pack manifest")
	}
	return m.Aliases, nil
}

func Extract(ref string) (string, Pack, error) {
	pack, err := Resolve(ref)
	if err != nil {
		return "", Pack{}, err
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", Pack{}, err
	}
	dir := filepath.Join(cache, "caphe", "rules")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", Pack{}, err
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil || !dirInfo.IsDir() {
		return "", Pack{}, fmt.Errorf("rule pack cache is not a directory: %s", dir)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", Pack{}, err
	}
	path := filepath.Join(dir, pack.Name+"-"+strings.TrimPrefix(pack.Digest, "sha256:")[:16]+".yaml")
	if validFile(path, pack.Digest) {
		return path, pack, nil
	}
	tmp, err := os.CreateTemp(dir, ".rulepack-*")
	if err != nil {
		return "", Pack{}, err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return "", Pack{}, err
	}
	if _, err := tmp.Write(pack.Bytes); err != nil {
		tmp.Close()
		return "", Pack{}, err
	}
	if err := tmp.Close(); err != nil {
		return "", Pack{}, err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return "", Pack{}, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", Pack{}, err
	}
	if !validFile(path, pack.Digest) {
		return "", Pack{}, fmt.Errorf("extracted rule pack digest mismatch")
	}
	return path, pack, nil
}

func validFile(path, digest string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	hash := sha256.Sum256(data)
	return "sha256:"+hex.EncodeToString(hash[:]) == digest
}
