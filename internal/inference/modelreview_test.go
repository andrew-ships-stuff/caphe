package inference

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andrew-ships-stuff/caphe/internal/modelreview"
)

func TestValidateModelThreatDraftRejectsUnsupportedOutput(t *testing.T) {
	allowed := map[string]bool{"identity-1": true}
	valid := `{"schema_version":"caphe.dev/inference/model-threat-hypotheses/v1","confidence":"hypothesis","hypotheses":[{"scenario":"Model revision changes","rationale":"Confirm the pinned revision.","evidence_ids":["identity-1"]}],"questions":[]}`
	if _, err := ValidateModelThreatDraft([]byte(valid), allowed); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		strings.Replace(valid, `"hypothesis"`, `"confirmed"`, 1),
		strings.Replace(valid, `"identity-1"`, `"fabricated"`, 1),
		strings.Replace(valid, `"questions":[]`, `"questions":[],"unknown":true`, 1),
		valid + ` {}`,
		strings.Replace(valid, `Model revision changes`, strings.Repeat("a", 241), 1),
	} {
		if _, err := ValidateModelThreatDraft([]byte(raw), allowed); err == nil {
			t.Fatalf("accepted invalid output %q", raw[:min(len(raw), 80)])
		}
	}
}

func TestPrivateModelEndpointRestrictions(t *testing.T) {
	for _, address := range []string{"http://127.0.0.1:8088/v1", "http://100.81.112.20:8088/v1", "http://192.168.0.127:8088/v1"} {
		if _, err := privateModelEndpoint(address); err != nil {
			t.Fatal(err)
		}
	}
	for _, address := range []string{"https://api.example.com/v1", "http://example.com/v1", "http://8.8.8.8:8088/v1", "http://127.0.0.1:8088/v1?x=1"} {
		if _, err := privateModelEndpoint(address); err == nil {
			t.Fatalf("accepted %s", address)
		}
	}
}

func TestDraftPublicModelThreatsUsesValidatedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"model":"test-model","choices":[{"finish_reason":"stop","message":{"content":"{\"schema_version\":\"caphe.dev/inference/model-threat-hypotheses/v1\",\"confidence\":\"hypothesis\",\"hypotheses\":[{\"scenario\":\"Publisher claim needs testing\",\"rationale\":\"Check independently.\",\"evidence_ids\":[\"model-identity-1\"]}],\"questions\":[]}"}}]}`)
	}))
	defer server.Close()
	request := modelreview.Template()
	request.Model.Deployment = "public-source-review"
	request.Model.RepositoryID = "google/example"
	request.Use.DataClass = "public"
	request.Evidence[0].Status = "verified"
	report := modelreview.Report{InputSHA256: "sha256:example"}
	got, err := DraftPublicModelThreats(context.Background(), server.URL+"/v1", "test-model", request, report)
	if err != nil {
		t.Fatal(err)
	}
	if got.Confidence != "hypothesis" || got.InputSHA256 != report.InputSHA256 || len(got.Hypotheses) != 1 {
		t.Fatalf("unexpected output %+v", got)
	}
	request.Use.DataClass = "internal"
	if _, err := DraftPublicModelThreats(context.Background(), server.URL+"/v1", "test-model", request, report); err == nil {
		t.Fatal("sent internal review")
	}
}
