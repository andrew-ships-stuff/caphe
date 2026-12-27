package adapters

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/findings"
	"github.com/andrew-ships-stuff/caphe/internal/rulepack"
	"github.com/andrew-ships-stuff/caphe/internal/standalone"
)

type Scanner struct{ id, binary, version string }

func NewScanner(id, binary string) *Scanner {
	return &Scanner{id: id, binary: binary, version: "adapter-v2"}
}
func (s *Scanner) resolveBinary() (string, error) {
	if path, err := standalone.Tool(s.binary); path != "" || err != nil {
		return path, err
	}
	return exec.LookPath(s.binary)
}
func (s *Scanner) ID() string                 { return s.id }
func (s *Scanner) Version() string            { return s.version }
func (s *Scanner) Capabilities() []Capability { return []Capability{"repository-scan"} }
func (s *Scanner) Detect(ctx context.Context) ToolInfo {
	p, err := s.resolveBinary()
	if err != nil {
		return ToolInfo{ID: s.id, Error: err.Error()}
	}
	args := []string{"version"}
	if s.binary == "opengrep" || s.binary == "osv-scanner" || s.binary == "checkov" || s.binary == "zizmor" {
		args = []string{"--version"}
	}
	out, _, _, err := RunCommand(ctx, ".", p, args, 1<<20)
	info := ToolInfo{ID: s.id, Available: err == nil, Path: p, Version: strings.TrimSpace(string(out))}
	if err != nil {
		info.Error = err.Error()
	}
	return info
}
func (s *Scanner) Validate(raw json.RawMessage) error {
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		return err
	}
	allowed := map[string]bool{}
	switch s.id {
	case "scanner.opengrep":
		allowed["ruleset"] = true
		allowed["rulesetDigest"] = true
	case "scanner.syft":
		allowed["outputFormat"] = true
	case "scanner.grype":
		allowed["input"] = true
	case "scanner.gitleaks":
		allowed["redact"] = true
	case "scanner.poutine":
		allowed["config"] = true
	case "scanner.opa":
		allowed["policy"] = true
		allowed["query"] = true
		allowed["input"] = true
	case "scanner.checkov":
		allowed["framework"] = true
		allowed["includeSensitiveOutput"] = true
	case "scanner.osv":
		allowed["offline"] = true
	case "scanner.kubescape":
		allowed["useArtifactsFrom"] = true
	}
	for k := range c {
		if !allowed[k] {
			return fmt.Errorf("unsupported configuration key %q", k)
		}
	}
	if s.id == "scanner.opengrep" {
		if value, ok := c["ruleset"]; ok {
			ref, ok := value.(string)
			if !ok || ref == "" || strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, "\r\n\x00") {
				return fmt.Errorf("invalid ruleset")
			}
		}
		if value, ok := c["rulesetDigest"]; ok {
			digest, ok := value.(string)
			if !ok || !validSHA256Digest(digest) {
				return fmt.Errorf("rulesetDigest must be a lowercase sha256 digest")
			}
		}
	}
	if s.id == "scanner.opa" {
		if _, err := requiredSafeString(c, "policy", true); err != nil {
			return err
		}
		if _, err := requiredSafeString(c, "query", false); err != nil {
			return err
		}
		if _, ok := c["input"]; ok {
			if _, err := requiredSafeString(c, "input", true); err != nil {
				return err
			}
		}
	}
	if s.id == "scanner.checkov" {
		if _, ok := c["framework"]; ok {
			if _, err := requiredSafeString(c, "framework", false); err != nil {
				return err
			}
		}
		if value, ok := c["includeSensitiveOutput"]; ok {
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("includeSensitiveOutput must be a boolean")
			}
		}
	}
	if s.id == "scanner.osv" {
		if value, ok := c["offline"]; ok {
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("offline must be a boolean")
			}
		}
	}
	if s.id == "scanner.kubescape" {
		if _, ok := c["useArtifactsFrom"]; ok {
			if _, err := requiredSafeString(c, "useArtifactsFrom", true); err != nil {
				return err
			}
		}
	}
	return nil
}
func (s *Scanner) Execute(ctx context.Context, req Request) (Result, error) {
	start := time.Now()
	p, err := s.resolveBinary()
	if err != nil {
		return Result{}, fmt.Errorf("%s unavailable: %w", s.binary, err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(req.Config, &cfg); err != nil {
		return Result{}, err
	}
	args, err := s.args(req.Target, cfg, req.Inputs)
	if err != nil {
		return Result{}, err
	}
	version := ""
	if s.id == "scanner.opengrep" {
		version = s.Detect(ctx).Version
	}
	var env []string
	if standalone.Available() {
		env = []string{"SYFT_CHECK_FOR_APP_UPDATE=false"}
	}
	if s.id == "scanner.poutine" && standalone.Available() {
		if _, configured := cfg["config"]; !configured {
			config, err := standalone.PoutineConfig()
			if err != nil {
				return Result{}, err
			}
			args = append(args, "--config", config)
		}
	}
	if s.id == "scanner.grype" && standalone.Available() {
		if err := standalone.EnsureGrypeDB(ctx, p); err != nil {
			return Result{}, err
		}
		env = append(env, standalone.GrypeEnv()...)
	}
	out, _, code, err := RunCommandEnv(ctx, req.Target, p, args, req.MaxOutput, env)
	if err != nil && !(s.id == "scanner.osv" && code == 1) {
		return Result{Command: append([]string{p}, args...), ExitCode: code, Duration: time.Since(start), Version: version}, err
	}
	if s.id == "scanner.checkov" {
		includeSensitive, _ := cfg["includeSensitiveOutput"].(bool)
		if !includeSensitive {
			out, err = redactCheckovOutput(out)
			if err != nil {
				return Result{Command: append([]string{p}, args...), ExitCode: code, Duration: time.Since(start)}, err
			}
		}
	}
	if s.id == "scanner.zizmor" {
		out, err = redactZizmorOutput(out)
		if err != nil {
			return Result{Command: append([]string{p}, args...), ExitCode: code, Duration: time.Since(start)}, err
		}
	}
	parsed, err := ParseScannerOutput(s.id, out)
	if err != nil {
		return Result{Raw: out, Command: append([]string{p}, args...), ExitCode: code, Duration: time.Since(start), Version: version}, err
	}
	if version == "" {
		version = s.Detect(ctx).Version
	}
	return Result{Findings: parsed, Raw: out, Command: append([]string{p}, args...), ExitCode: code, Duration: time.Since(start), Version: version}, nil
}
func (s *Scanner) args(target string, cfg map[string]any, inputs map[string]string) ([]string, error) {
	switch s.id {
	case "scanner.opengrep":
		rules := "caphe:rules-core"
		if v, ok := cfg["ruleset"].(string); ok && v != "" {
			rules = v
		}
		if strings.HasPrefix(rules, "-") {
			return nil, fmt.Errorf("invalid ruleset")
		}
		if rules == "caphe:standalone-rules" {
			return nil, fmt.Errorf("caphe:standalone-rules was replaced; use caphe:rules-core and recompile")
		}
		if strings.HasPrefix(rules, "caphe:") {
			resolved, pack, err := rulepack.Extract(rules)
			if err != nil {
				return nil, err
			}
			if expected, ok := cfg["rulesetDigest"].(string); ok && expected != pack.Digest {
				return nil, fmt.Errorf("bundled ruleset digest mismatch")
			}
			if rules == "caphe:rules-core" && standalone.Available() {
				resolved, err = standalone.Rules()
				if err != nil {
					return nil, err
				}
			}
			rules = resolved
		} else if expected, ok := cfg["rulesetDigest"].(string); ok {
			if rules == "auto" || strings.HasPrefix(rules, "p/") || strings.HasPrefix(rules, "r/") || strings.HasPrefix(rules, "s/") || strings.Contains(rules, "://") {
				return nil, fmt.Errorf("remote ruleset bytes cannot be verified by Caphe")
			}
			path := rules
			if !filepath.IsAbs(path) {
				path = filepath.Join(target, path)
			}
			file, err := os.Open(path)
			if err != nil {
				return nil, fmt.Errorf("read local ruleset: %w", err)
			}
			info, err := file.Stat()
			if err != nil || !info.Mode().IsRegular() || info.Size() > 8<<20 {
				file.Close()
				return nil, fmt.Errorf("local ruleset must be a regular file under 8 MiB")
			}
			data, err := io.ReadAll(io.LimitReader(file, 8<<20+1))
			closeErr := file.Close()
			if err != nil {
				return nil, fmt.Errorf("read local ruleset: %w", err)
			}
			if closeErr != nil || len(data) > 8<<20 {
				return nil, fmt.Errorf("local ruleset exceeds 8 MiB or could not be closed")
			}
			sum := sha256.Sum256(data)
			if got := fmt.Sprintf("sha256:%x", sum); got != expected {
				return nil, fmt.Errorf("local ruleset digest mismatch")
			}
			rules, err = snapshotLocalRules(data, expected, filepath.Ext(path))
			if err != nil {
				return nil, err
			}
		}
		return []string{"scan", "--json", "--config", rules, "."}, nil
	case "scanner.syft":
		format := "cyclonedx-json"
		if v, ok := cfg["outputFormat"].(string); ok && v != "" {
			format = v
		}
		if format != "cyclonedx-json" && format != "syft-json" {
			return nil, fmt.Errorf("unsupported outputFormat %q", format)
		}
		return []string{"scan", ".", "-o", format}, nil
	case "scanner.grype":
		input := "."
		if _, hasReference := cfg["input"]; hasReference && inputs["input"] == "" {
			return nil, fmt.Errorf("required Grype input artifact is unavailable")
		}
		if v := inputs["input"]; v != "" {
			input = "sbom:" + v
		}
		return []string{input, "-o", "json"}, nil
	case "scanner.gitleaks":
		return []string{"dir", ".", "--report-format", "json", "--report-path", "-", "--redact", "--exit-code", "0"}, nil
	case "scanner.poutine":
		args := []string{"analyze_local", ".", "--format", "sarif", "--quiet"}
		if v, ok := cfg["config"].(string); ok && v != "" {
			if strings.HasPrefix(v, "-") || filepath.IsAbs(v) || strings.Contains(filepath.ToSlash(v), "../") {
				return nil, fmt.Errorf("invalid poutine config path")
			}
			args = append(args, "--config", v)
		}
		return args, nil
	case "scanner.osv":
		args := []string{"scan", "source", "--format", "json", "--recursive"}
		if offline, _ := cfg["offline"].(bool); offline {
			args = append(args, "--offline")
		}
		return append(args, "."), nil
	case "scanner.checkov":
		args := []string{"-d", ".", "-o", "json", "--soft-fail", "--skip-results-upload", "--skip-download"}
		includeSensitive, _ := cfg["includeSensitiveOutput"].(bool)
		if !includeSensitive {
			args = append(args, "--compact")
		}
		if framework, ok := cfg["framework"].(string); ok && framework != "" {
			args = append(args, "--framework", framework)
		}
		return args, nil
	case "scanner.kubescape":
		args := []string{"scan", ".", "--format", "sarif"}
		if _, ok := cfg["useArtifactsFrom"]; ok {
			artifacts, err := requiredSafeString(cfg, "useArtifactsFrom", true)
			if err != nil {
				return nil, err
			}
			args = append(args, "--use-artifacts-from", artifacts)
		}
		return args, nil
	case "scanner.zizmor":
		return []string{"--offline", "--format", "sarif", "--no-exit-codes", "--no-progress", "--strict-collection", "--no-config", "."}, nil
	case "scanner.opa":
		policy, err := requiredSafeString(cfg, "policy", true)
		if err != nil {
			return nil, err
		}
		query, err := requiredSafeString(cfg, "query", false)
		if err != nil {
			return nil, err
		}
		args := []string{"eval", "--format", "json", "--data", policy}
		if _, ok := cfg["input"]; ok {
			input, err := requiredSafeString(cfg, "input", true)
			if err != nil {
				return nil, err
			}
			args = append(args, "--input", input)
		}
		return append(args, query), nil
	}
	return nil, fmt.Errorf("unsupported scanner")
}

func validSHA256Digest(digest string) bool {
	if len(digest) != len("sha256:")+64 || !strings.HasPrefix(digest, "sha256:") {
		return false
	}
	for _, c := range digest[len("sha256:"):] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func snapshotLocalRules(data []byte, digest, extension string) (string, error) {
	if extension != ".json" && extension != ".yml" {
		extension = ".yaml"
	}
	root, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(root, "caphe", "rules")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("local ruleset cache is not a directory")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "local-"+strings.TrimPrefix(digest, "sha256:")+extension)
	if verifiedRuleFile(path, digest) {
		return path, nil
	}
	tmp, err := os.CreateTemp(dir, ".local-rule-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(0o400); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		if verifiedRuleFile(path, digest) {
			return path, nil
		}
		return "", err
	}
	if !verifiedRuleFile(path, digest) {
		return "", fmt.Errorf("local ruleset snapshot digest mismatch")
	}
	return path, nil
}

func verifiedRuleFile(path, digest string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 8<<20 {
		return false
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(file, 8<<20+1))
	closeErr := file.Close()
	if err != nil || closeErr != nil || len(data) > 8<<20 {
		return false
	}
	sum := sha256.Sum256(data)
	return fmt.Sprintf("sha256:%x", sum) == digest
}

func ParseScannerOutput(tool string, raw []byte) (findings.Result, error) {
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return findings.Result{}, fmt.Errorf("parse %s JSON: %w", tool, err)
	}
	if err := validateScannerDocument(tool, doc); err != nil {
		return findings.Result{}, fmt.Errorf("parse %s JSON: %w", tool, err)
	}
	result := findings.Result{Metadata: map[string]any{"source": tool}}
	switch tool {
	case "scanner.opengrep":
		m, _ := doc.(map[string]any)
		rows, _ := m["results"].([]any)
		for _, row := range rows {
			r, _ := row.(map[string]any)
			path, _ := r["path"].(string)
			check, _ := r["check_id"].(string)
			extra, _ := r["extra"].(map[string]any)
			msg, _ := extra["message"].(string)
			sev, _ := extra["severity"].(string)
			start, _ := r["start"].(map[string]any)
			result.Findings = append(result.Findings, newFinding(tool, check, msg, sev, path, intNumber(start["line"]), r))
		}
	case "scanner.gitleaks":
		rows, _ := doc.([]any)
		for _, row := range rows {
			r, _ := row.(map[string]any)
			rule, _ := r["RuleID"].(string)
			desc, _ := r["Description"].(string)
			file, _ := r["File"].(string)
			result.Findings = append(result.Findings, newFinding(tool, rule, desc, "high", file, intNumber(r["StartLine"]), redactMap(r)))
		}
	case "scanner.grype":
		m, _ := doc.(map[string]any)
		rows, _ := m["matches"].([]any)
		for _, row := range rows {
			r, _ := row.(map[string]any)
			vuln, _ := r["vulnerability"].(map[string]any)
			art, _ := r["artifact"].(map[string]any)
			id, _ := vuln["id"].(string)
			sev, _ := vuln["severity"].(string)
			name, _ := art["name"].(string)
			ver, _ := art["version"].(string)
			result.Findings = append(result.Findings, newFinding(tool, id, fmt.Sprintf("%s affects %s@%s", id, name, ver), sev, "", 0, r))
		}
	case "scanner.syft":
		// An SBOM is evidence rather than a vulnerability list. Preserve package count in metadata.
		m, _ := doc.(map[string]any)
		if rows, ok := m["components"].([]any); ok {
			result.Metadata["packageCount"] = len(rows)
		} else if rows, ok := m["artifacts"].([]any); ok {
			result.Metadata["packageCount"] = len(rows)
		}
	case "scanner.poutine", "scanner.kubescape", "scanner.zizmor":
		parseSARIF(tool, doc, &result)
	case "scanner.osv":
		parseOSV(doc, &result)
	case "scanner.checkov":
		parseCheckov(doc, &result)
	case "scanner.opa":
		parseOPA(doc, &result)
	default:
		return findings.Result{}, fmt.Errorf("unsupported parser %q", tool)
	}
	return result, nil
}

func parseSARIF(tool string, doc any, result *findings.Result) {
	m, _ := doc.(map[string]any)
	runs, _ := m["runs"].([]any)
	for _, runValue := range runs {
		run, _ := runValue.(map[string]any)
		results, _ := run["results"].([]any)
		for _, resultValue := range results {
			r, _ := resultValue.(map[string]any)
			ruleID, _ := r["ruleId"].(string)
			level, _ := r["level"].(string)
			if tool == "scanner.zizmor" {
				if properties, ok := r["properties"].(map[string]any); ok {
					if severity, ok := properties["zizmor/severity"].(string); ok {
						level = severity
					}
				}
			}
			message := ruleID
			if msg, ok := r["message"].(map[string]any); ok {
				if value, ok := msg["text"].(string); ok && value != "" {
					message = value
				}
			}
			path := ""
			line := 0
			if locations, ok := r["locations"].([]any); ok && len(locations) > 0 {
				if loc, ok := locations[0].(map[string]any); ok {
					if physical, ok := loc["physicalLocation"].(map[string]any); ok {
						if artifact, ok := physical["artifactLocation"].(map[string]any); ok {
							path, _ = artifact["uri"].(string)
						}
						if region, ok := physical["region"].(map[string]any); ok {
							line = intNumber(region["startLine"])
						}
					}
				}
			}
			result.Findings = append(result.Findings, newFinding(tool, ruleID, message, level, path, line, r))
		}
	}
}

func parseOSV(doc any, result *findings.Result) {
	m, _ := doc.(map[string]any)
	rows, _ := m["results"].([]any)
	for _, rowValue := range rows {
		row, _ := rowValue.(map[string]any)
		source, _ := row["source"].(map[string]any)
		path, _ := source["path"].(string)
		packages, _ := row["packages"].([]any)
		for _, packageValue := range packages {
			packageRow, _ := packageValue.(map[string]any)
			pkg, _ := packageRow["package"].(map[string]any)
			name, _ := pkg["name"].(string)
			version, _ := pkg["version"].(string)
			vulnerabilities, _ := packageRow["vulnerabilities"].([]any)
			for _, vulnerabilityValue := range vulnerabilities {
				vulnerability, _ := vulnerabilityValue.(map[string]any)
				id, _ := vulnerability["id"].(string)
				title, _ := vulnerability["summary"].(string)
				if title == "" {
					title = fmt.Sprintf("%s affects %s@%s", id, name, version)
				}
				severity := osvSeverity(vulnerability)
				props := map[string]any{"source": source, "package": pkg, "vulnerability": vulnerability}
				result.Findings = append(result.Findings, newFinding("scanner.osv", id, title, severity, path, 0, props))
			}
		}
	}
}

func osvSeverity(vulnerability map[string]any) string {
	if database, ok := vulnerability["database_specific"].(map[string]any); ok {
		if severity, ok := database["severity"].(string); ok {
			return severity
		}
	}
	return "unknown"
}

func parseCheckov(doc any, result *findings.Result) {
	walkJSON(doc, func(m map[string]any) {
		rows, ok := m["failed_checks"].([]any)
		if !ok {
			return
		}
		for _, rowValue := range rows {
			row, _ := rowValue.(map[string]any)
			id, _ := row["check_id"].(string)
			title, _ := row["check_name"].(string)
			path, _ := row["file_path"].(string)
			severity, _ := row["severity"].(string)
			line := firstLine(row["file_line_range"])
			result.Findings = append(result.Findings, newFinding("scanner.checkov", id, title, severity, strings.TrimPrefix(path, "/"), line, row))
		}
	})
}

func redactCheckovOutput(raw []byte) ([]byte, error) {
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse scanner.checkov JSON for redaction: %w", err)
	}
	redactCheckovValue(doc)
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encode redacted scanner.checkov JSON: %w", err)
	}
	return out, nil
}

func redactZizmorOutput(raw []byte) ([]byte, error) {
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse scanner.zizmor SARIF: %w", err)
	}
	if err := validateScannerDocument("scanner.zizmor", doc); err != nil {
		return nil, fmt.Errorf("parse scanner.zizmor SARIF: %w", err)
	}
	runs := make([]any, 0)
	for _, value := range doc.(map[string]any)["runs"].([]any) {
		run := value.(map[string]any)
		results := make([]any, 0)
		for _, item := range run["results"].([]any) {
			original := item.(map[string]any)
			result := map[string]any{"ruleId": original["ruleId"]}
			if level, ok := original["level"].(string); ok {
				result["level"] = level
			}
			if message, ok := original["message"].(map[string]any); ok {
				if value, ok := message["text"].(string); ok {
					result["message"] = map[string]any{"text": value}
				}
			}
			if properties, ok := original["properties"].(map[string]any); ok {
				safe := map[string]any{}
				for _, key := range []string{"zizmor/severity", "zizmor/confidence", "zizmor/persona"} {
					if value, ok := properties[key].(string); ok {
						safe[key] = value
					}
				}
				if len(safe) > 0 {
					result["properties"] = safe
				}
			}
			locations := make([]any, 0)
			if rows, ok := original["locations"].([]any); ok {
				for _, row := range rows {
					location, _ := row.(map[string]any)
					physical, _ := location["physicalLocation"].(map[string]any)
					artifact, _ := physical["artifactLocation"].(map[string]any)
					region, _ := physical["region"].(map[string]any)
					path, _ := artifact["uri"].(string)
					if path == "" {
						continue
					}
					cleanRegion := map[string]any{}
					for _, key := range []string{"startLine", "startColumn", "endLine", "endColumn"} {
						if number, ok := region[key].(float64); ok {
							cleanRegion[key] = number
						}
					}
					locations = append(locations, map[string]any{"physicalLocation": map[string]any{"artifactLocation": map[string]any{"uri": path}, "region": cleanRegion}})
				}
			}
			if len(locations) > 0 {
				result["locations"] = locations
			}
			results = append(results, result)
		}
		runs = append(runs, map[string]any{"tool": map[string]any{"driver": map[string]any{"name": "zizmor"}}, "invocations": []any{map[string]any{"executionSuccessful": true}}, "results": results})
	}
	return json.Marshal(map[string]any{"version": "2.1.0", "runs": runs})
}

func redactCheckovValue(value any) {
	switch v := value.(type) {
	case []any:
		for _, child := range v {
			redactCheckovValue(child)
		}
	case map[string]any:
		for key, child := range v {
			switch strings.ToLower(key) {
			case "code_block", "connected_node", "evaluations", "fixed_definition", "entity_tags":
				delete(v, key)
			default:
				redactCheckovValue(child)
			}
		}
	}
}

func parseOPA(doc any, result *findings.Result) {
	m, _ := doc.(map[string]any)
	rows, _ := m["result"].([]any)
	for _, rowValue := range rows {
		row, _ := rowValue.(map[string]any)
		expressions, _ := row["expressions"].([]any)
		for _, expressionValue := range expressions {
			expression, _ := expressionValue.(map[string]any)
			appendOPAValue(expression["value"], result)
		}
	}
}

func appendOPAValue(value any, result *findings.Result) {
	switch v := value.(type) {
	case []any:
		for _, item := range v {
			appendOPAValue(item, result)
		}
	case map[string]any:
		id := firstString(v, "id", "rule_id", "code")
		if id == "" {
			id = contentRuleID("policy-violation", v)
		}
		title := firstString(v, "message", "msg", "title")
		path := firstString(v, "path", "file")
		severity := firstString(v, "severity", "level")
		result.Findings = append(result.Findings, newFinding("scanner.opa", id, title, severity, path, intNumber(v["line"]), v))
	case string:
		result.Findings = append(result.Findings, newFinding("scanner.opa", contentRuleID("policy-violation", v), v, "unknown", "", 0, map[string]any{"value": v}))
	case bool:
		if v {
			result.Findings = append(result.Findings, newFinding("scanner.opa", "policy-violation", "OPA policy violation", "unknown", "", 0, map[string]any{"value": v}))
		}
	}
}

func contentRuleID(prefix string, value any) string {
	data, _ := json.Marshal(value)
	sum := sha256.Sum256(data)
	return prefix + "-sha256:" + hex.EncodeToString(sum[:])
}

func walkJSON(value any, visit func(map[string]any)) {
	switch v := value.(type) {
	case []any:
		for _, child := range v {
			walkJSON(child, visit)
		}
	case map[string]any:
		visit(v)
		for _, child := range v {
			walkJSON(child, visit)
		}
	}
}

func firstLine(value any) int {
	rows, _ := value.([]any)
	if len(rows) == 0 {
		return 0
	}
	return intNumber(rows[0])
}

func firstString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := m[key].(string); ok && value != "" {
			return value
		}
	}
	return ""
}

func requiredSafeString(config map[string]any, key string, path bool) (string, error) {
	value, ok := config[key].(string)
	if !ok || value == "" {
		return "", fmt.Errorf("%s must be a non-empty string", key)
	}
	if strings.HasPrefix(value, "-") || strings.ContainsAny(value, "\x00\r\n") {
		return "", fmt.Errorf("invalid %s", key)
	}
	if path && (filepath.IsAbs(value) || strings.Contains(filepath.ToSlash(value), "../")) {
		return "", fmt.Errorf("invalid %s path", key)
	}
	return value, nil
}
func intNumber(v any) int { f, _ := v.(float64); return int(f) }
func normalizedSeverity(s string) findings.Severity {
	switch strings.ToLower(s) {
	case "critical":
		return findings.SeverityCritical
	case "high", "warning", "error":
		return findings.SeverityHigh
	case "medium":
		return findings.SeverityMedium
	case "low":
		return findings.SeverityLow
	case "info", "note":
		return findings.SeverityInfo
	default:
		return findings.SeverityUnknown
	}
}
func newFinding(tool, rule, title, sev, path string, line int, props map[string]any) findings.Finding {
	if title == "" {
		title = rule
	}
	identity := []any{tool, rule, filepath.ToSlash(path), line}
	// An advisory can affect multiple package instances in the same snapshot.
	if tool == "scanner.grype" {
		artifact, _ := props["artifact"].(map[string]any)
		locations, _ := artifact["locations"].([]any)
		locations = append([]any(nil), locations...)
		sort.Slice(locations, func(i, j int) bool {
			left, _ := json.Marshal(locations[i])
			right, _ := json.Marshal(locations[j])
			return string(left) < string(right)
		})
		identity = append(identity, artifact["name"], artifact["version"], artifact["type"], artifact["purl"], locations)
	} else if tool == "scanner.osv" {
		identity = append(identity, props["package"])
	}
	fpRaw, _ := json.Marshal(identity)
	sum := sha256.Sum256(fpRaw)
	fp := "sha256:" + hex.EncodeToString(sum[:])
	return findings.Finding{ID: fp, Fingerprint: fp, Tool: tool, RuleID: rule, Title: title, Severity: normalizedSeverity(sev), Location: findings.Location{Path: filepath.ToSlash(path), StartLine: line}, Properties: props}
}
func redactMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		switch strings.ToLower(k) {
		case "secret", "match", "entropy":
			continue
		}
		out[k] = v
	}
	return out
}
