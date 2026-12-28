package textscan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

const MaxBytes = 1 << 20
const MaxFindings = 100

type Finding struct {
	ID         string `json:"id"`
	RuleID     string `json:"ruleId"`
	Category   string `json:"category"`
	Title      string `json:"title"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	StartLine  int    `json:"startLine"`
}

type Result struct {
	SchemaVersion string    `json:"schemaVersion"`
	ID            string    `json:"id,omitempty"`
	Checks        []string  `json:"checks"`
	Findings      []Finding `json:"findings"`
	Truncated     bool      `json:"truncated"`
}

type rule struct {
	id, category, title, severity string
	pattern                       *regexp.Regexp
}

var rules = []rule{
	{"credential-assignment", "secret", "Possible credential assignment", "high", regexp.MustCompile(`(?i)\b(?:api[_-]?key|secret|password|access[_-]?token)\b\s*[:=]\s*["']?[A-Za-z0-9_./+\-=]{12,}`)},
	{"private-key", "secret", "Possible private key", "high", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?P[R]IVATE KEY-----`)},
	{"prompt-override", "injection", "Possible instruction override", "medium", regexp.MustCompile(`(?i)\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|system|developer)\s+instructions\b`)},
	{"role-spoof", "injection", "Possible role spoofing", "medium", regexp.MustCompile(`(?im)(?:\[\s*im_start\s*\]\s*system|<\|im_start\|>\s*system|^\s*system\s*:)`)},
	{"email-address", "pii", "Possible email address", "low", regexp.MustCompile(`(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b`)},
	{"us-phone", "pii", "Possible US phone number", "low", regexp.MustCompile(`\b(?:\+1[-. ]?)?(?:\([2-9][0-9]{2}\)|[2-9][0-9]{2})[-. ]?[2-9][0-9]{2}[-. ]?[0-9]{4}\b`)},
}

func ParseChecks(value string) ([]string, error) {
	if value == "" || value == "all" {
		return []string{"secret", "injection", "pii"}, nil
	}
	seen := map[string]bool{}
	var checks []string
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item != "secret" && item != "injection" && item != "pii" {
			return nil, fmt.Errorf("unknown text check %q", item)
		}
		if seen[item] {
			return nil, fmt.Errorf("duplicate text check %q", item)
		}
		seen[item] = true
		checks = append(checks, item)
	}
	return checks, nil
}

func Scan(id, input string, checks []string) (Result, error) {
	if len(input) > MaxBytes || !utf8.ValidString(input) {
		return Result{}, fmt.Errorf("text must be UTF-8 and at most %d bytes", MaxBytes)
	}
	if len(id) > 128 || strings.ContainsAny(id, "\r\n\x00") {
		return Result{}, fmt.Errorf("invalid text ID")
	}
	selected := map[string]bool{}
	for _, check := range checks {
		if check != "secret" && check != "injection" && check != "pii" || selected[check] {
			return Result{}, fmt.Errorf("invalid text check %q", check)
		}
		selected[check] = true
	}
	if len(selected) == 0 {
		return Result{}, fmt.Errorf("at least one text check is required")
	}
	result := Result{SchemaVersion: "caphe.dev/text-result/v1alpha1", ID: id, Checks: checks, Findings: []Finding{}}
	for _, rule := range rules {
		if !selected[rule.category] {
			continue
		}
		lastOffset, line := 0, 1
		for _, loc := range rule.pattern.FindAllStringIndex(input, MaxFindings-len(result.Findings)+1) {
			if len(result.Findings) == MaxFindings {
				result.Truncated = true
				return result, nil
			}
			line += strings.Count(input[lastOffset:loc[0]], "\n")
			lastOffset = loc[0]
			digest := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%d", rule.id, line, loc[0])))
			result.Findings = append(result.Findings, Finding{ID: hex.EncodeToString(digest[:16]), RuleID: rule.id, Category: rule.category, Title: rule.title, Severity: rule.severity, Confidence: "hypothesis", StartLine: line})
		}
	}
	return result, nil
}
