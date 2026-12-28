package modelreview

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

const InputSchemaVersion = "caphe.dev/model-review/input/v1"
const ResultSchemaVersion = "caphe.dev/model-review/result/v1"
const MaxInputBytes = 2 << 20

var baseline = []string{"model-identity", "provenance", "license", "data-handling", "safety-evaluation", "adversarial-testing", "public-review", "change-control", "deployment-controls"}

func Template() Request {
	evidence := make([]Evidence, 0, len(baseline))
	for _, category := range baseline {
		evidence = append(evidence, Evidence{ID: category + "-1", Category: category, Status: "not_checked"})
	}
	return Request{SchemaVersion: InputSchemaVersion, AsOf: "", Model: Model{Deployment: "hosted-api"}, Use: Use{DataClass: "internal"}, Policy: Policy{MaxEvidenceAgeDays: 365}, Evidence: evidence}
}

type Request struct {
	SchemaVersion string     `json:"schema_version"`
	AsOf          string     `json:"as_of"`
	Model         Model      `json:"model"`
	Use           Use        `json:"use"`
	Policy        Policy     `json:"policy"`
	Evidence      []Evidence `json:"evidence"`
}
type Model struct {
	Provider             string `json:"provider"`
	Name                 string `json:"name"`
	Version              string `json:"version"`
	Deployment           string `json:"deployment"`
	APIModelID           string `json:"api_model_id,omitempty"`
	WeightsSHA256        string `json:"weights_sha256,omitempty"`
	ProviderJurisdiction string `json:"provider_jurisdiction,omitempty"`
	RepositoryID         string `json:"repository_id,omitempty"`
}
type Use struct {
	Purpose        string `json:"purpose"`
	DataClass      string `json:"data_class"`
	ToolAccess     bool   `json:"tool_access"`
	Retrieval      bool   `json:"retrieval"`
	UntrustedInput bool   `json:"untrusted_input"`
	FineTuned      bool   `json:"fine_tuned"`
	HumanOversight bool   `json:"human_oversight"`
}
type Policy struct {
	ID                           string        `json:"id"`
	Version                      string        `json:"version"`
	RequiredEvidence             []string      `json:"required_evidence,omitempty"`
	AllowedProviderJurisdictions []string      `json:"allowed_provider_jurisdictions,omitempty"`
	MaxEvidenceAgeDays           int           `json:"max_evidence_age_days,omitempty"`
	Requirements                 []Requirement `json:"requirements,omitempty"`
}
type Requirement struct {
	ID            string `json:"id"`
	Category      string `json:"category"`
	ExpectedValue string `json:"expected_value"`
	Decision      string `json:"decision,omitempty"`
}
type Evidence struct {
	ID         string `json:"id"`
	Category   string `json:"category"`
	Status     string `json:"status"`
	Source     string `json:"source,omitempty"`
	ObservedAt string `json:"observed_at,omitempty"`
	Note       string `json:"note,omitempty"`
	Value      string `json:"value,omitempty"`
	Excerpt    string `json:"excerpt,omitempty"`
}
type Check struct {
	Category    string   `json:"category"`
	Status      string   `json:"status"`
	EvidenceIDs []string `json:"evidence_ids"`
}
type Threat struct {
	ID               string `json:"id"`
	Scenario         string `json:"scenario"`
	ReviewAction     string `json:"review_action"`
	EvidenceCategory string `json:"evidence_category"`
	EvidenceStatus   string `json:"evidence_status"`
}
type Report struct {
	SchemaVersion string              `json:"schema_version"`
	InputSHA256   string              `json:"input_sha256"`
	ModelID       string              `json:"model_id"`
	ModelVersion  string              `json:"model_version"`
	Deployment    string              `json:"deployment"`
	PolicyID      string              `json:"policy_id"`
	PolicyVersion string              `json:"policy_version"`
	Assessment    string              `json:"assessment"`
	Checks        []Check             `json:"checks"`
	Threats       []Threat            `json:"threats"`
	NextSteps     []string            `json:"next_steps"`
	Requirements  []RequirementResult `json:"requirements"`
}
type RequirementResult struct {
	ID            string   `json:"id"`
	Category      string   `json:"category"`
	ExpectedValue string   `json:"expected_value"`
	ObservedValue string   `json:"observed_value,omitempty"`
	Status        string   `json:"status"`
	Basis         string   `json:"basis"`
	EvidenceIDs   []string `json:"evidence_ids"`
	Sources       []string `json:"sources"`
}

func ReviewJSON(reader io.Reader) (Report, error) {
	raw, err := io.ReadAll(io.LimitReader(reader, MaxInputBytes+1))
	if err != nil {
		return Report{}, fmt.Errorf("read model review input: %w", err)
	}
	if len(raw) > MaxInputBytes {
		return Report{}, fmt.Errorf("model review input exceeds %d bytes", MaxInputBytes)
	}
	request, err := ParseRequest(raw)
	if err != nil {
		return Report{}, err
	}
	return Evaluate(request, raw), nil
}

func ParseRequest(raw []byte) (Request, error) {
	if err := rejectDuplicateKeys(raw); err != nil {
		return Request{}, err
	}
	var request Request
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return Request{}, fmt.Errorf("invalid model review JSON: %w", err)
	}
	if decoder.Decode(new(any)) != io.EOF {
		return Request{}, fmt.Errorf("invalid model review JSON: trailing content")
	}
	if err := validate(request); err != nil {
		return Request{}, err
	}
	return request, nil
}

func rejectDuplicateKeys(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var walk func() error
	walk = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delimiter {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}
				key := keyToken.(string)
				if seen[key] {
					return fmt.Errorf("duplicate JSON key %q", key)
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err := decoder.Token()
			return err
		case '[':
			for decoder.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err := decoder.Token()
			return err
		default:
			return fmt.Errorf("unexpected JSON delimiter")
		}
	}
	return walk()
}

func validate(r Request) error {
	if r.SchemaVersion != InputSchemaVersion {
		return fmt.Errorf("schema_version must be %q", InputSchemaVersion)
	}
	asOf, err := timestamp(r.AsOf)
	if err != nil {
		return fmt.Errorf("as_of: %w", err)
	}
	for field, value := range map[string]string{"model.provider": r.Model.Provider, "model.name": r.Model.Name, "model.version": r.Model.Version, "use.purpose": r.Use.Purpose, "policy.id": r.Policy.ID, "policy.version": r.Policy.Version} {
		if err := bounded(field, value, 1, 256); err != nil {
			return err
		}
	}
	if !oneOf(r.Model.Deployment, "hosted-api", "self-hosted", "public-source-review") {
		return fmt.Errorf("model.deployment must be hosted-api, self-hosted, or public-source-review")
	}
	if r.Model.Deployment == "hosted-api" && (r.Model.APIModelID == "" || r.Model.WeightsSHA256 != "") {
		return fmt.Errorf("hosted-api requires api_model_id and no weights_sha256")
	}
	if r.Model.Deployment == "self-hosted" && (len(r.Model.WeightsSHA256) != 71 || !strings.HasPrefix(r.Model.WeightsSHA256, "sha256:") || r.Model.APIModelID != "") {
		return fmt.Errorf("self-hosted requires weights_sha256 and no api_model_id")
	}
	if r.Model.Deployment == "public-source-review" {
		if r.Model.APIModelID != "" || r.Model.WeightsSHA256 != "" || r.Model.RepositoryID == "" || len(r.Model.Version) != 40 {
			return fmt.Errorf("public-source-review requires repository_id and a 40-character revision, without API or weight identity")
		}
		if _, err := hex.DecodeString(r.Model.Version); err != nil {
			return fmt.Errorf("invalid model revision: %w", err)
		}
	}
	if err := bounded("model.repository_id", r.Model.RepositoryID, 0, 256); err != nil {
		return err
	}
	if r.Model.WeightsSHA256 != "" {
		if _, err := hex.DecodeString(strings.TrimPrefix(r.Model.WeightsSHA256, "sha256:")); err != nil {
			return fmt.Errorf("invalid weights_sha256: %w", err)
		}
	}
	if err := bounded("model.api_model_id", r.Model.APIModelID, 0, 256); err != nil {
		return err
	}
	if err := bounded("model.provider_jurisdiction", r.Model.ProviderJurisdiction, 0, 64); err != nil {
		return err
	}
	if !oneOf(r.Use.DataClass, "public", "internal", "restricted") {
		return fmt.Errorf("use.data_class must be public, internal, or restricted")
	}
	if r.Policy.MaxEvidenceAgeDays < 0 || r.Policy.MaxEvidenceAgeDays > 3650 {
		return fmt.Errorf("policy.max_evidence_age_days must be 0..3650")
	}
	if len(r.Evidence) > 500 || len(r.Policy.RequiredEvidence) > 100 || len(r.Policy.AllowedProviderJurisdictions) > 100 || len(r.Policy.Requirements) > 100 {
		return fmt.Errorf("too many evidence or policy entries")
	}
	seen := map[string]bool{}
	for _, category := range r.Policy.RequiredEvidence {
		if err := bounded("required_evidence category", category, 1, 80); err != nil {
			return err
		}
		if seen[category] {
			return fmt.Errorf("duplicate required category %q", category)
		}
		seen[category] = true
	}
	seen = map[string]bool{}
	for _, jurisdiction := range r.Policy.AllowedProviderJurisdictions {
		if err := bounded("allowed jurisdiction", jurisdiction, 1, 64); err != nil {
			return err
		}
		if seen[jurisdiction] {
			return fmt.Errorf("duplicate allowed jurisdiction %q", jurisdiction)
		}
		seen[jurisdiction] = true
	}
	seen = map[string]bool{}
	for _, requirement := range r.Policy.Requirements {
		if err := bounded("requirement.id", requirement.ID, 1, 80); err != nil {
			return err
		}
		if seen[requirement.ID] {
			return fmt.Errorf("duplicate requirement %q", requirement.ID)
		}
		seen[requirement.ID] = true
		if err := bounded("requirement.category", requirement.Category, 1, 80); err != nil {
			return err
		}
		if err := bounded("requirement.expected_value", requirement.ExpectedValue, 1, 256); err != nil {
			return err
		}
		if requirement.Decision != "" && !oneOf(requirement.Decision, "check", "deny") {
			return fmt.Errorf("requirement %q decision must be check or deny", requirement.ID)
		}
	}
	seen = map[string]bool{}
	for _, e := range r.Evidence {
		if err := bounded("evidence.id", e.ID, 1, 80); err != nil {
			return err
		}
		if seen[e.ID] {
			return fmt.Errorf("duplicate evidence id %q", e.ID)
		}
		seen[e.ID] = true
		if err := bounded("evidence.category", e.Category, 1, 80); err != nil {
			return err
		}
		if !oneOf(e.Status, "verified", "not_found", "conflicting", "stale", "not_applicable", "not_checked") {
			return fmt.Errorf("evidence %q: invalid status", e.ID)
		}
		if err := bounded("evidence.source", e.Source, 0, 2048); err != nil {
			return err
		}
		if err := bounded("evidence.note", e.Note, 0, 2048); err != nil {
			return err
		}
		if err := bounded("evidence.value", e.Value, 0, 256); err != nil {
			return err
		}
		if len(e.Excerpt) > 3000 || strings.ContainsRune(e.Excerpt, '\x00') {
			return fmt.Errorf("evidence %q excerpt exceeds limit", e.ID)
		}
		if e.Status == "verified" && (e.Source == "" || e.ObservedAt == "") {
			return fmt.Errorf("evidence %q: verified requires source and observed_at", e.ID)
		}
		if e.Status == "verified" && e.Category == "provider-jurisdiction" && e.Value == "" {
			return fmt.Errorf("evidence %q: jurisdiction requires value", e.ID)
		}
		if e.Status == "not_applicable" && e.Note == "" {
			return fmt.Errorf("evidence %q: not_applicable requires a reason", e.ID)
		}
		if e.ObservedAt != "" {
			observed, err := timestamp(e.ObservedAt)
			if err != nil {
				return fmt.Errorf("evidence %q observed_at: %w", e.ID, err)
			}
			if observed.After(asOf) {
				return fmt.Errorf("evidence %q observed_at is after as_of", e.ID)
			}
		}
	}
	return nil
}

func bounded(field, value string, min, max int) error {
	if len(strings.TrimSpace(value)) < min || len(value) > max || strings.ContainsAny(value, "\x00\r\n") {
		return fmt.Errorf("%s must be %d..%d characters on one line", field, min, max)
	}
	return nil
}
func timestamp(value string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("must be RFC3339 timestamp")
	}
	return t, nil
}
func oneOf(value string, options ...string) bool {
	for _, option := range options {
		if value == option {
			return true
		}
	}
	return false
}

func Evaluate(r Request, raw []byte) Report {
	digest := sha256.Sum256(raw)
	modelID := r.Model.RepositoryID
	if modelID == "" {
		modelID = r.Model.APIModelID
	}
	if modelID == "" {
		modelID = r.Model.Name
	}
	report := Report{SchemaVersion: ResultSchemaVersion, InputSHA256: "sha256:" + hex.EncodeToString(digest[:]), ModelID: modelID, ModelVersion: r.Model.Version, Deployment: r.Model.Deployment, PolicyID: r.Policy.ID, PolicyVersion: r.Policy.Version, Checks: []Check{}, Threats: []Threat{}, NextSteps: []string{}, Requirements: []RequirementResult{}}
	required := map[string]bool{}
	for _, c := range baseline {
		required[c] = true
	}
	for _, c := range r.Policy.RequiredEvidence {
		required[c] = true
	}
	for _, requirement := range r.Policy.Requirements {
		if requirement.Decision != "deny" {
			required[requirement.Category] = true
		}
	}
	if len(r.Policy.AllowedProviderJurisdictions) > 0 {
		required["provider-jurisdiction"] = true
	}
	categories := make([]string, 0, len(required))
	for c := range required {
		categories = append(categories, c)
	}
	sort.Strings(categories)
	asOf, _ := timestamp(r.AsOf)
	assessment := "eligible_for_human_review"
	statuses := map[string]string{}
	for _, c := range categories {
		check := Check{Category: c, Status: "missing", EvidenceIDs: []string{}}
		verified, conflicting := false, false
		fallback := "missing"
		for _, e := range r.Evidence {
			if e.Category != c {
				continue
			}
			check.EvidenceIDs = append(check.EvidenceIDs, e.ID)
			if fallback == "missing" || e.Status == "stale" || e.Status == "not_found" {
				fallback = e.Status
			}
			if e.Status == "conflicting" {
				conflicting = true
			}
			if e.Status == "verified" {
				observed, _ := timestamp(e.ObservedAt)
				if r.Policy.MaxEvidenceAgeDays == 0 || asOf.Sub(observed) <= time.Duration(r.Policy.MaxEvidenceAgeDays)*24*time.Hour {
					if c == "provider-jurisdiction" && e.Value != r.Model.ProviderJurisdiction {
						conflicting = true
					} else {
						verified = true
					}
				} else {
					fallback = "stale"
				}
			}
		}
		sort.Strings(check.EvidenceIDs)
		check.Status = fallback
		if verified {
			check.Status = "satisfied"
		}
		if conflicting {
			check.Status = "conflicting"
		}
		statuses[c] = check.Status
		if check.Status == "conflicting" {
			assessment = "conflicting"
		} else if check.Status != "satisfied" && assessment == "eligible_for_human_review" {
			assessment = "incomplete"
		}
		if check.Status != "satisfied" {
			report.NextSteps = append(report.NextSteps, "Resolve "+c+" evidence ("+check.Status+")")
		}
		report.Checks = append(report.Checks, check)
	}
	if len(r.Policy.AllowedProviderJurisdictions) > 0 && statuses["provider-jurisdiction"] == "satisfied" {
		allowed := false
		for _, j := range r.Policy.AllowedProviderJurisdictions {
			if j == r.Model.ProviderJurisdiction {
				allowed = true
			}
		}
		if !allowed {
			assessment = "policy_blocked"
			report.NextSteps = append(report.NextSteps, "Provider jurisdiction is outside the policy allowlist; human policy review required")
		}
	}
	for _, requirement := range r.Policy.Requirements {
		result := RequirementResult{ID: requirement.ID, Category: requirement.Category, ExpectedValue: requirement.ExpectedValue, Status: "unknown", Basis: "missing_evidence", EvidenceIDs: []string{}, Sources: []string{}}
		if requirement.Decision == "deny" {
			result.Status = "no"
			result.Basis = "policy_deny"
			report.Requirements = append(report.Requirements, result)
			continue
		}
		values := map[string]bool{}
		for _, evidence := range r.Evidence {
			if evidence.Category != requirement.Category {
				continue
			}
			if evidence.Status == "conflicting" {
				result.Status = "conflicting"
				result.Basis = "conflicting_evidence"
			}
			if evidence.Status != "verified" {
				continue
			}
			observed, _ := timestamp(evidence.ObservedAt)
			if r.Policy.MaxEvidenceAgeDays > 0 && asOf.Sub(observed) > time.Duration(r.Policy.MaxEvidenceAgeDays)*24*time.Hour {
				continue
			}
			if evidence.Value == "" {
				continue
			}
			values[evidence.Value] = true
			result.EvidenceIDs = append(result.EvidenceIDs, evidence.ID)
			result.Sources = append(result.Sources, evidence.Source)
		}
		sort.Strings(result.EvidenceIDs)
		sort.Strings(result.Sources)
		if len(values) > 1 {
			result.Status = "conflicting"
			result.Basis = "conflicting_evidence"
		} else if len(values) == 1 && result.Status != "conflicting" {
			for value := range values {
				result.ObservedValue = value
			}
			result.Basis = "verified_evidence"
			if result.ObservedValue == requirement.ExpectedValue {
				result.Status = "yes"
			} else {
				result.Status = "no"
			}
		}
		if result.Status != "yes" {
			report.NextSteps = append(report.NextSteps, "Review requirement "+requirement.ID+" ("+result.Status+")")
		}
		if result.Status == "conflicting" && assessment != "policy_blocked" {
			assessment = "conflicting"
		}
		if result.Status == "unknown" && assessment == "eligible_for_human_review" {
			assessment = "incomplete"
		}
		report.Requirements = append(report.Requirements, result)
	}
	report.Assessment = assessment
	add := func(id, scenario, action, category string) {
		report.Threats = append(report.Threats, Threat{id, scenario, action, category, statuses[category]})
	}
	add("MR-01", "Unpinned or substituted model release", "Confirm exact endpoint or weight digest and change notification", "model-identity")
	add("MR-02", "Compromised publisher, weights, adapter, or dependency", "Verify publisher provenance, artifact integrity, and release chain", "provenance")
	add("MR-03", "Unsafe output or instruction following under adversarial prompts", "Run version-specific bounded adversarial tests in the deployed configuration", "adversarial-testing")
	add("MR-04", "Unreviewed capability or safety changes in a new release", "Compare version-specific public and internal evaluations", "safety-evaluation")
	if r.Use.UntrustedInput || r.Use.Retrieval {
		add("MR-05", "Prompt injection from untrusted content", "Test instruction/data separation with representative hostile content", "adversarial-testing")
	}
	if r.Use.ToolAccess {
		add("MR-06", "Model-directed tools exceed intended authority", "Constrain tools by deterministic authorization and require approval for consequential actions", "deployment-controls")
	}
	if r.Use.DataClass != "public" || r.Model.Deployment == "hosted-api" {
		add("MR-07", "Sensitive prompts or outputs exposed through service, logs, or training", "Verify contract, retention, processing regions, access, and logging controls", "data-handling")
	}
	if r.Use.FineTuned {
		add("MR-08", "Fine-tune or adapter introduces poisoning or behavior drift", "Record adapter digest, data lineage, and post-tune test results", "provenance")
	}
	if !r.Use.HumanOversight {
		add("MR-09", "Incorrect output reaches users or systems without review", "Define deterministic validation and human escalation for consequential outputs", "deployment-controls")
	}
	return report
}
