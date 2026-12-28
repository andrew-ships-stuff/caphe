package modelreview

import (
	"encoding/json"
	"strings"
	"testing"
)

func fixture() Request {
	r := Template()
	r.AsOf = "2026-12-27T00:00:00Z"
	r.Model.Provider, r.Model.Name, r.Model.Version, r.Model.APIModelID = "Example", "Example Model", "v1", "example-v1"
	r.Model.ProviderJurisdiction = "US"
	r.Use.Purpose = "Draft documentation"
	r.Policy.ID, r.Policy.Version = "company", "1"
	for i := range r.Evidence {
		r.Evidence[i].Status = "verified"
		r.Evidence[i].Source = "https://example.test/source"
		r.Evidence[i].ObservedAt = "2026-12-01T00:00:00Z"
	}
	return r
}
func encode(t *testing.T, r Request) []byte {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestReviewBaselineAndConditionalThreats(t *testing.T) {
	r := fixture()
	r.Use.ToolAccess, r.Use.Retrieval, r.Use.FineTuned = true, true, true
	report, err := ReviewJSON(strings.NewReader(string(encode(t, r))))
	if err != nil {
		t.Fatal(err)
	}
	if report.Assessment != "eligible_for_human_review" || len(report.Checks) != 9 || len(report.Threats) != 9 {
		t.Fatalf("unexpected report: %+v", report)
	}
	r.Evidence = r.Evidence[:1]
	report, err = ReviewJSON(strings.NewReader(string(encode(t, r))))
	if err != nil || report.Assessment != "incomplete" {
		t.Fatalf("missing evidence: %+v %v", report, err)
	}
}

func TestReviewJurisdictionEvidenceAndFreshness(t *testing.T) {
	r := fixture()
	r.Policy.AllowedProviderJurisdictions = []string{"US"}
	r.Evidence = append(r.Evidence, Evidence{ID: "jurisdiction-1", Category: "provider-jurisdiction", Status: "verified", Source: "https://example.test/legal", ObservedAt: "2026-12-01T00:00:00Z", Value: "US"})
	for _, tc := range []struct {
		name   string
		change func(*Request)
		want   string
	}{
		{"matching", func(*Request) {}, "eligible_for_human_review"},
		{"disallowed", func(r *Request) { r.Model.ProviderJurisdiction = "CN"; r.Evidence[len(r.Evidence)-1].Value = "CN" }, "policy_blocked"},
		{"mismatch", func(r *Request) { r.Evidence[len(r.Evidence)-1].Value = "CN" }, "conflicting"},
		{"stale", func(r *Request) { r.Evidence[len(r.Evidence)-1].ObservedAt = "2024-01-01T00:00:00Z" }, "incomplete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := r
			q.Evidence = append([]Evidence(nil), r.Evidence...)
			tc.change(&q)
			got, err := ReviewJSON(strings.NewReader(string(encode(t, q))))
			if err != nil || got.Assessment != tc.want {
				t.Fatalf("got %s, %v", got.Assessment, err)
			}
		})
	}
}

func TestRequirementAnswersStayScopedToTheirEvidence(t *testing.T) {
	r := fixture()
	r.Policy.Requirements = []Requirement{{ID: "customer-data", Category: "customer-data-authorization", ExpectedValue: "allowed"}}
	r.Evidence = append(r.Evidence, Evidence{ID: "customer-1", Category: "customer-data-authorization", Status: "verified", Value: "denied", Source: "https://example.test/policy", ObservedAt: "2026-12-01T00:00:00Z"})
	report, err := ReviewJSON(strings.NewReader(string(encode(t, r))))
	if err != nil {
		t.Fatal(err)
	}
	if got := report.Requirements[0]; got.Status != "no" || got.Basis != "verified_evidence" || len(got.Sources) != 1 {
		t.Fatalf("unexpected requirement %+v", got)
	}
	r.Evidence = append(r.Evidence, Evidence{ID: "customer-2", Category: "customer-data-authorization", Status: "verified", Value: "allowed", Source: "https://example.test/other", ObservedAt: "2026-12-01T00:00:00Z"})
	report, err = ReviewJSON(strings.NewReader(string(encode(t, r))))
	if err != nil || report.Requirements[0].Status != "conflicting" || report.Assessment != "conflicting" {
		t.Fatalf("conflicting evidence: %+v %v", report.Requirements, err)
	}
}

func TestReviewRejectsInvalidInputs(t *testing.T) {
	r := fixture()
	for _, raw := range []string{`{"schema_version":"x","schema_version":"x"}`, `{} {}`, `{"unknown":1}`, strings.Repeat(" ", MaxInputBytes+1)} {
		if _, err := ReviewJSON(strings.NewReader(raw)); err == nil {
			t.Fatalf("accepted %q", raw[:min(len(raw), 30)])
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*Request)
	}{
		{"future evidence", func(r *Request) { r.Evidence[0].ObservedAt = "2027-01-01T00:00:00Z" }},
		{"unattributed evidence", func(r *Request) { r.Evidence[0].Source = "" }},
		{"unknown deployment", func(r *Request) { r.Model.Deployment = "unknown" }},
		{"unqualified not applicable", func(r *Request) { r.Evidence[0].Status = "not_applicable" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := r
			q.Evidence = append([]Evidence(nil), r.Evidence...)
			tc.change(&q)
			if _, err := ParseRequest(encode(t, q)); err == nil {
				t.Fatal("accepted invalid request")
			}
		})
	}
}
