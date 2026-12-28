package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/andrew-ships-stuff/caphe/internal/modelreview"
)

func TestModelReviewScriptFlow(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "request.json")
	output := filepath.Join(dir, "report.json")
	var stdout, stderr bytes.Buffer
	if err := Execute(context.Background(), []string{"model", "init", "--output", input}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if err := Execute(context.Background(), []string{"model", "init", "--output", input}, &stdout, &stderr); err == nil {
		t.Fatal("template overwrote existing file")
	}
	raw, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	var request modelreview.Request
	if err := json.Unmarshal(raw, &request); err != nil {
		t.Fatal(err)
	}
	request.AsOf = "2026-12-27T00:00:00Z"
	request.Model.Provider, request.Model.Name, request.Model.Version, request.Model.APIModelID = "Example", "Model", "v1", "example-v1"
	request.Use.Purpose = "Draft text"
	request.Policy.ID, request.Policy.Version = "company", "1"
	raw, _ = json.Marshal(request)
	if err := os.WriteFile(input, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Execute(context.Background(), []string{"model", "review", "--input", input, "--output", output}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	reportRaw, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var report modelreview.Report
	if err := json.Unmarshal(reportRaw, &report); err != nil {
		t.Fatal(err)
	}
	if report.Assessment != "incomplete" || len(report.NextSteps) == 0 {
		t.Fatalf("unexpected report %+v", report)
	}
	if err := Execute(context.Background(), []string{"model", "review", "--input", input, "--output", input}, &stdout, &stderr); err == nil {
		t.Fatal("input overwritten")
	}
}
