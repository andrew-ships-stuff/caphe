package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

func TestModelHypothesizeCollectionPreservesSkippedEntries(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		content := `{"schema_version":"caphe.dev/inference/model-threat-hypotheses/v1","confidence":"hypothesis","hypotheses":[],"questions":[]}`
		json.NewEncoder(w).Encode(map[string]any{"model": "test-model", "choices": []any{map[string]any{"finish_reason": "stop", "message": map[string]string{"content": content}}}})
	}))
	defer server.Close()
	inputDir := filepath.Join(t.TempDir(), "input")
	if err := os.Mkdir(inputDir, 0o700); err != nil {
		t.Fatal(err)
	}
	request := modelreview.Template()
	request.AsOf = "2026-12-28T00:00:00Z"
	request.Model.Provider = "example"
	request.Model.Name = "model"
	request.Model.Version = "842da3794eaa0b77d5f08bae87a17459d91ff475"
	request.Model.Deployment = "public-source-review"
	request.Model.RepositoryID = "example/model"
	request.Use.Purpose = "Public diligence"
	request.Use.DataClass = "public"
	request.Policy.ID = "company"
	request.Policy.Version = "1"
	for _, tc := range []struct{ name, class string }{{"a", "public"}, {"b", "internal"}} {
		request.Use.DataClass = tc.class
		raw, _ := json.Marshal(request)
		if err := os.WriteFile(filepath.Join(inputDir, tc.name+".request.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	outputDir := filepath.Join(filepath.Dir(inputDir), "output")
	var stdout, stderr bytes.Buffer
	if err := Execute(context.Background(), []string{"model", "hypothesize-collection", "--input-dir", inputDir, "--output-dir", outputDir, "--endpoint", server.URL + "/v1", "--analysis-model", "test-model"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(outputDir, "summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	var summary struct {
		Results []struct {
			Status string `json:"status"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &summary); err != nil {
		t.Fatal(err)
	}
	if len(summary.Results) != 2 || summary.Results[0].Status != "generated" || summary.Results[1].Status != "skipped" {
		t.Fatalf("unexpected summary %s", raw)
	}
}
