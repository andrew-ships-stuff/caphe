package modelreview

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const HuggingFaceBaseURL = "https://huggingface.co"
const CollectSchemaVersion = "caphe.dev/model-review/collect/v1"
const googleJurisdictionSource = "https://www.sec.gov/Archives/edgar/data/1652044/000165204426000018/goog-20251231.htm"
const googleJurisdictionObservedAt = "2026-12-28T00:00:00Z"

type CollectConfig struct {
	SchemaVersion string `json:"schema_version"`
	Policy        Policy `json:"policy"`
	Use           Use    `json:"use"`
}

func ParseCollectConfig(raw []byte) (CollectConfig, error) {
	if len(raw) > MaxInputBytes {
		return CollectConfig{}, fmt.Errorf("collection config exceeds size limit")
	}
	if err := rejectDuplicateKeys(raw); err != nil {
		return CollectConfig{}, err
	}
	var config CollectConfig
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return CollectConfig{}, err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return CollectConfig{}, fmt.Errorf("collection config has trailing content")
	}
	if config.SchemaVersion != CollectSchemaVersion {
		return CollectConfig{}, fmt.Errorf("invalid collection config schema_version")
	}
	return config, nil
}

func PublicHTTPClient() *http.Client {
	return &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return fmt.Errorf("redirects are forbidden for public model metadata")
	}}
}

type collectionData struct {
	Slug  string `json:"slug"`
	Items []struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	} `json:"items"`
}
type modelData struct {
	ID           string `json:"id"`
	SHA          string `json:"sha"`
	Author       string `json:"author"`
	LastModified string `json:"lastModified"`
	CardData     struct {
		License string `json:"license"`
	} `json:"cardData"`
}

// CollectHuggingFace records only API-observed identity and a dated, curated Google parent-company fact.
// Other publisher and model-card claims remain unchecked for a reviewer to assess.
func CollectHuggingFace(ctx context.Context, client *http.Client, baseURL, collection string, policy Policy, use Use, asOf time.Time) ([]Request, error) {
	if client == nil {
		return nil, fmt.Errorf("HTTP client is required")
	}
	owner, name, ok := strings.Cut(collection, "/")
	if !ok || !safeSegment(owner) || !safeSegment(name) {
		return nil, fmt.Errorf("collection must be owner/name")
	}
	var listing collectionData
	if err := fetchJSON(ctx, client, baseURL+"/api/collections/"+owner+"/"+name, &listing); err != nil {
		return nil, err
	}
	if listing.Slug == "" || !strings.HasPrefix(listing.Slug, collection+"-") {
		return nil, fmt.Errorf("collection identity mismatch")
	}
	if len(listing.Items) == 0 || len(listing.Items) > 100 {
		return nil, fmt.Errorf("collection must contain 1..100 items")
	}
	requests := make([]Request, 0, len(listing.Items))
	seen := map[string]bool{}
	for _, item := range listing.Items {
		if item.Type != "model" {
			continue
		}
		_, modelName, ok := strings.Cut(item.ID, "/")
		if !ok || !strings.HasPrefix(item.ID, owner+"/") || !safeSegment(modelName) || seen[item.ID] {
			return nil, fmt.Errorf("invalid or duplicate model ID in collection")
		}
		seen[item.ID] = true
		var details modelData
		apiURL := baseURL + "/api/models/" + item.ID
		if err := fetchJSON(ctx, client, apiURL, &details); err != nil {
			return nil, err
		}
		if details.ID != item.ID || details.Author != owner || len(details.SHA) != 40 {
			return nil, fmt.Errorf("model %q identity mismatch", item.ID)
		}
		if _, err := hex.DecodeString(details.SHA); err != nil {
			return nil, fmt.Errorf("model %q has invalid revision", item.ID)
		}
		cardURL := baseURL + "/" + item.ID + "/raw/" + details.SHA + "/README.md"
		card, err := fetchText(ctx, client, cardURL, 200<<10)
		if err != nil {
			return nil, fmt.Errorf("model %q card: %w", item.ID, err)
		}
		r := Template()
		r.AsOf = asOf.UTC().Format(time.RFC3339)
		r.Model = Model{Provider: owner, Name: modelName, Version: details.SHA, Deployment: "public-source-review", RepositoryID: item.ID}
		r.Use = use
		r.Policy = policy
		for i := range r.Evidence {
			r.Evidence[i].Source = cardURL
			if r.Evidence[i].Category == "model-identity" {
				r.Evidence[i].Status = "verified"
				r.Evidence[i].Source = apiURL
				r.Evidence[i].ObservedAt = r.AsOf
				r.Evidence[i].Value = details.SHA
				r.Evidence[i].Note = "Hugging Face API returned this repository ID, owner, and immutable revision; publisher authenticity and weight integrity remain separate checks"
			}
			if r.Evidence[i].Category == "license" && details.CardData.License != "" {
				r.Evidence[i].Note = "Publisher-declared license: " + details.CardData.License + "; legal applicability not checked"
			}
			if r.Evidence[i].Category == "safety-evaluation" {
				r.Evidence[i].Excerpt = sectionExcerpt(card, "Ethics and Safety")
			}
			if r.Evidence[i].Category == "provenance" {
				r.Evidence[i].Excerpt = sectionExcerpt(card, "Model Data")
			}
		}
		if owner == "google" {
			r.Evidence = append(r.Evidence,
				Evidence{ID: "google-parent-jurisdiction", Category: "publisher-parent-jurisdiction", Status: "verified", Source: googleJurisdictionSource, ObservedAt: googleJurisdictionObservedAt, Value: "US", Note: "Curated Alphabet/Google Delaware incorporation fact; covers corporate parent only, not model developer, contracting entity, or processing region"},
				Evidence{ID: "developer-entity-1", Category: "model-developer-jurisdiction", Status: "not_checked", Source: cardURL, Note: "Model card names Google DeepMind; exact legal developer entity is unresolved"},
			)
		}
		if err := validate(r); err != nil {
			return nil, fmt.Errorf("collected model %q: %w", item.ID, err)
		}
		requests = append(requests, r)
	}
	if len(requests) == 0 {
		return nil, fmt.Errorf("collection contains no models")
	}
	return requests, nil
}

func safeSegment(value string) bool {
	if value == "" || len(value) > 128 || value == "." || value == ".." {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

func fetchJSON(ctx context.Context, client *http.Client, address string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch public model metadata: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("public model metadata returned HTTP %d", response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, MaxInputBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > MaxInputBytes {
		return fmt.Errorf("public model metadata exceeds size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(out); err != nil {
		return fmt.Errorf("decode public model metadata: %w", err)
	}
	if decoder.Decode(new(any)) != io.EOF {
		return fmt.Errorf("public model metadata has trailing content or exceeds size limit")
	}
	return nil
}

func fetchText(ctx context.Context, client *http.Client, address string, limit int64) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return "", err
	}
	response, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return "", err
	}
	if int64(len(raw)) > limit {
		return "", fmt.Errorf("model card exceeds size limit")
	}
	return string(raw), nil
}

func sectionExcerpt(card, title string) string {
	lines := strings.Split(card, "\n")
	start := -1
	for i, line := range lines {
		if strings.HasPrefix(line, "## ") && strings.Contains(strings.ToLower(line), strings.ToLower(title)) {
			start = i
			break
		}
	}
	if start < 0 {
		return ""
	}
	var section strings.Builder
	for i := start; i < len(lines); i++ {
		if i > start && strings.HasPrefix(lines[i], "## ") {
			break
		}
		section.WriteString(lines[i])
		section.WriteByte('\n')
		if section.Len() >= 2800 {
			break
		}
	}
	runes := []rune(section.String())
	if len(runes) > 2000 {
		runes = runes[:2000]
	}
	return strings.TrimSpace(string(runes))
}
