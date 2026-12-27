package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

const version = "1.1.0"
const engineVersion = "2.2.0"

type sourceRule struct {
	ID        string   `yaml:"id"`
	Languages []string `yaml:"languages"`
	Message   string   `yaml:"message"`
	Severity  string   `yaml:"severity"`
	Metadata  struct {
		Owner             string `yaml:"owner"`
		SupportedEngine   string `yaml:"supported_engine"`
		Provenance        string `yaml:"provenance"`
		License           string `yaml:"license"`
		Rationale         string `yaml:"rationale"`
		SeverityRationale string `yaml:"severity_rationale"`
		Fixtures          struct {
			Positive          string `yaml:"positive"`
			Negative          string `yaml:"negative"`
			ExpectedStartLine int    `yaml:"expected_start_line"`
			ExpectedEndLine   int    `yaml:"expected_end_line"`
		} `yaml:"fixtures"`
	} `yaml:"metadata"`
}

type selectedRule struct {
	Node     *yaml.Node
	ID       string
	Language string
	Group    string
}

type manifestPack struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Digest        string `json:"digest"`
	RuleCount     int    `json:"ruleCount"`
	EngineVersion string `json:"engineVersion"`
}

func main() {
	check := flag.Bool("check", false, "verify generated packs")
	flag.Parse()
	if err := build(*check); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func build(check bool) error {
	groups := []string{"core", "infrastructure", "experimental"}
	var rules []selectedRule
	seen := map[string]bool{}
	for _, group := range groups {
		entries, err := os.ReadDir(filepath.Join("rules", group))
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
				return fmt.Errorf("unexpected rule source %s/%s", group, entry.Name())
			}
			path := filepath.Join("rules", group, entry.Name())
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if !bytes.HasPrefix(data, []byte("# SPDX-License-Identifier: MIT\n")) || bytes.Contains(data, []byte("fix:")) {
				return fmt.Errorf("%s requires MIT provenance and no auto-fix", path)
			}
			var doc yaml.Node
			if err := yaml.Unmarshal(data, &doc); err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			if len(doc.Content) != 1 || len(doc.Content[0].Content) != 2 || doc.Content[0].Content[0].Value != "rules" {
				return fmt.Errorf("%s must contain only rules", path)
			}
			sequence := doc.Content[0].Content[1]
			if sequence.Kind != yaml.SequenceNode || len(sequence.Content) != 1 {
				return fmt.Errorf("%s must contain exactly one rule", path)
			}
			var rule sourceRule
			if err := sequence.Content[0].Decode(&rule); err != nil {
				return err
			}
			if !strings.HasPrefix(rule.ID, "caphe.") || seen[rule.ID] || len(rule.Languages) != 1 || rule.Message == "" || !slices.Contains([]string{"WARNING", "ERROR", "INFO"}, rule.Severity) {
				return fmt.Errorf("%s has invalid or duplicate ID/language/severity", path)
			}
			if rule.Metadata.Owner != "Caphe" || rule.Metadata.SupportedEngine != engineVersion || rule.Metadata.Provenance != "Original Caphe rule" || rule.Metadata.License != "MIT" || rule.Metadata.Rationale == "" || rule.Metadata.SeverityRationale == "" || rule.Metadata.Fixtures.ExpectedStartLine < 1 || rule.Metadata.Fixtures.ExpectedEndLine < rule.Metadata.Fixtures.ExpectedStartLine {
				return fmt.Errorf("%s lacks reviewed metadata", path)
			}
			for _, fixture := range []string{rule.Metadata.Fixtures.Positive, rule.Metadata.Fixtures.Negative} {
				if !strings.HasPrefix(fixture, "tests/fixtures/rules/"+group+"/") || strings.Contains(fixture, "..") {
					return fmt.Errorf("%s has invalid fixture path %s", path, fixture)
				}
				if _, err := os.Stat(fixture); err != nil {
					return fmt.Errorf("%s fixture %s: %w", path, fixture, err)
				}
			}
			seen[rule.ID] = true
			rules = append(rules, selectedRule{Node: sequence.Content[0], ID: rule.ID, Language: rule.Languages[0], Group: group})
		}
	}
	aliasesData, err := os.ReadFile("rules/aliases.json")
	if err != nil {
		return err
	}
	var aliases map[string]string
	if err := json.Unmarshal(aliasesData, &aliases); err != nil {
		return err
	}
	for old, current := range aliases {
		if !strings.HasPrefix(old, "caphe.") || seen[old] || !seen[current] {
			return fmt.Errorf("invalid rule alias %s => %s", old, current)
		}
	}
	packGroups := map[string]func(selectedRule) bool{
		"core":           func(r selectedRule) bool { return r.Group == "core" },
		"go":             func(r selectedRule) bool { return r.Group == "core" && r.Language == "go" },
		"python":         func(r selectedRule) bool { return r.Group == "core" && r.Language == "python" },
		"javascript":     func(r selectedRule) bool { return r.Group == "core" && r.Language == "javascript" },
		"typescript":     func(r selectedRule) bool { return r.Group == "core" && r.Language == "typescript" },
		"infrastructure": func(r selectedRule) bool { return r.Group == "infrastructure" },
		"experimental":   func(r selectedRule) bool { return r.Group == "experimental" },
	}
	names := make([]string, 0, len(packGroups))
	for name := range packGroups {
		names = append(names, name)
	}
	slices.Sort(names)
	var manifest []manifestPack
	for _, name := range names {
		root := &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{{Kind: yaml.ScalarNode, Value: "rules", Tag: "!!str"}, {Kind: yaml.SequenceNode}}}
		count := 0
		for _, rule := range rules {
			if packGroups[name](rule) {
				root.Content[1].Content = append(root.Content[1].Content, rule.Node)
				count++
			}
		}
		if count == 0 {
			return fmt.Errorf("pack %s has no rules", name)
		}
		body, err := yaml.Marshal(root)
		if err != nil {
			return err
		}
		if err := write(filepath.Join("internal", "rulepack", "packs", name+".yaml"), body, check); err != nil {
			return err
		}
		hash := sha256.Sum256(body)
		manifest = append(manifest, manifestPack{Name: name, Version: version, Digest: "sha256:" + hex.EncodeToString(hash[:]), RuleCount: count, EngineVersion: engineVersion})
	}
	manifestData, err := json.MarshalIndent(struct {
		Schema  int               `json:"schema"`
		Packs   []manifestPack    `json:"packs"`
		Aliases map[string]string `json:"aliases"`
	}{Schema: 1, Packs: manifest, Aliases: aliases}, "", "  ")
	if err != nil {
		return err
	}
	return write(filepath.Join("internal", "rulepack", "packs", "manifest.json"), append(manifestData, '\n'), check)
}

func write(path string, data []byte, check bool) error {
	if check {
		got, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, data) {
			return fmt.Errorf("stale generated rule pack %s", path)
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return err
	}
	return nil
}
