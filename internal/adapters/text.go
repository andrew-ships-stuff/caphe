package adapters

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/findings"
	"github.com/andrew-ships-stuff/caphe/internal/textscan"
)

type Text struct{}

func (*Text) ID() string                 { return "scanner.text" }
func (*Text) Version() string            { return "text-v1" }
func (*Text) Capabilities() []Capability { return []Capability{"text-scan"} }
func (t *Text) Detect(context.Context) ToolInfo {
	return ToolInfo{ID: t.ID(), Available: true, Version: t.Version()}
}
func (*Text) Validate(raw json.RawMessage) error {
	var cfg struct {
		Checks string `json:"checks"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("trailing text scanner configuration")
	}
	_, err := textscan.ParseChecks(cfg.Checks)
	return err
}
func (t *Text) Execute(ctx context.Context, req Request) (Result, error) {
	start := time.Now()
	if err := t.Validate(req.Config); err != nil {
		return Result{}, err
	}
	var cfg struct {
		Checks string `json:"checks"`
	}
	if err := json.Unmarshal(req.Config, &cfg); err != nil {
		return Result{}, err
	}
	checks, _ := textscan.ParseChecks(cfg.Checks)
	path := filepath.Join(req.Target, "input.txt")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > textscan.MaxBytes {
		return Result{}, fmt.Errorf("text input must be a regular file under %d bytes", textscan.MaxBytes)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	file, err := os.Open(path)
	if err != nil {
		return Result{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, textscan.MaxBytes+1))
	if err != nil {
		return Result{}, err
	}
	scan, err := textscan.Scan("", string(data), checks)
	if err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	raw, err := json.Marshal(scan)
	if err != nil {
		return Result{}, err
	}
	if req.MaxOutput > 0 && int64(len(raw)) > req.MaxOutput {
		return Result{}, fmt.Errorf("text scanner output exceeds limit")
	}
	fs := findings.Result{Findings: make([]findings.Finding, 0, len(scan.Findings)), Metadata: map[string]any{"source": "scanner.text", "truncated": scan.Truncated}}
	for _, item := range scan.Findings {
		fp := "sha256:" + item.ID
		fs.Findings = append(fs.Findings, findings.Finding{ID: fp, Fingerprint: fp, Tool: t.ID(), RuleID: item.RuleID, Title: item.Title, Severity: findings.Severity(item.Severity), Category: item.Category, Description: "Heuristic indicator; verify before acting", Location: findings.Location{Path: "input.txt", StartLine: item.StartLine}, Properties: map[string]any{"confidence": "hypothesis"}})
	}
	return Result{Findings: fs, Raw: raw, Version: t.Version(), Duration: time.Since(start)}, nil
}
