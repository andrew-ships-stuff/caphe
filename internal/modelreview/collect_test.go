package modelreview

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCollectPublicCollectionHasScopedDecisions(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/collections/google/gemma-4":
			w.Write([]byte(`{"slug":"google/gemma-4-abc123","items":[{"id":"google/gemma-4-31B-it","type":"model"}]}`))
		case "/api/models/google/gemma-4-31B-it":
			w.Write([]byte(`{"id":"google/gemma-4-31B-it","author":"google","sha":"842da3794eaa0b77d5f08bae87a17459d91ff475","cardData":{"license":"apache-2.0"}}`))
		case "/google/gemma-4-31B-it/raw/842da3794eaa0b77d5f08bae87a17459d91ff475/README.md":
			w.Write([]byte("## **Model Data**\nPublisher data summary.\n## **Ethics and Safety**\nPublisher evaluation summary.\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	policy := Policy{ID: "company", Version: "1", MaxEvidenceAgeDays: 365, Requirements: []Requirement{
		{ID: "us-parent", Category: "publisher-parent-jurisdiction", ExpectedValue: "US"},
		{ID: "developer", Category: "model-developer-jurisdiction", ExpectedValue: "US"},
		{ID: "federal", Category: "federal-data-authorization", ExpectedValue: "allowed", Decision: "deny"},
	}}
	use := Use{Purpose: "Public diligence", DataClass: "public", HumanOversight: true}
	requests, err := CollectHuggingFace(context.Background(), PublicHTTPClient(), server.URL, "google/gemma-4", policy, use, time.Date(2026, 12, 28, 1, 0, 0, 0, time.UTC))
	if err != nil || len(requests) != 1 {
		t.Fatalf("collection: %d %v", len(requests), err)
	}
	request := requests[0]
	if request.Model.Deployment != "public-source-review" || request.Model.RepositoryID != "google/gemma-4-31B-it" {
		t.Fatalf("wrong model %+v", request.Model)
	}
	if request.Evidence[4].Excerpt == "" {
		t.Fatal("missing public model-card excerpt")
	}
	raw, _ := json.Marshal(request)
	report, err := ReviewJSON(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if report.Assessment != "incomplete" || len(report.Requirements) != 3 {
		t.Fatalf("unexpected report %+v", report)
	}
	for i, want := range []string{"yes", "unknown", "no"} {
		if report.Requirements[i].Status != want {
			t.Fatalf("requirement %s = %s", report.Requirements[i].ID, report.Requirements[i].Status)
		}
	}
}

func TestCollectRejectsUntrustedCollectionIdentity(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"slug":"google/gemma-4-abc","items":[{"id":"other/model","type":"model"}]}`))
	}))
	defer server.Close()
	_, err := CollectHuggingFace(context.Background(), PublicHTTPClient(), server.URL, "google/gemma-4", Policy{ID: "x", Version: "1"}, Use{Purpose: "Test", DataClass: "public"}, time.Date(2026, 12, 28, 1, 0, 0, 0, time.UTC))
	if err == nil {
		t.Fatal("accepted model from a different owner")
	}
	for _, slug := range []string{"../metadata", "google/../../other", "https://example.test/collection"} {
		if _, err := CollectHuggingFace(context.Background(), PublicHTTPClient(), server.URL, slug, Policy{}, Use{}, time.Now()); err == nil {
			t.Fatalf("accepted slug %q", slug)
		}
	}
}

func TestCollectConfigRejectsUnknownAndDuplicateFields(t *testing.T) {
	for _, raw := range []string{`{"schema_version":"caphe.dev/model-review/collect/v1","unknown":1}`, `{"schema_version":"x","schema_version":"x"}`, `{} {}`} {
		if _, err := ParseCollectConfig([]byte(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}
