package cluster

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andrew-ships-stuff/caphe/internal/adapters"
	"github.com/andrew-ships-stuff/caphe/internal/audit"
	"github.com/andrew-ships-stuff/caphe/internal/compiler"
	"github.com/andrew-ships-stuff/caphe/internal/workflow"
)

func TestTextJobTenantScopeResultAndSourceCleanup(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	registry := adapters.DefaultRegistry()
	definition, err := workflow.Load("caphe:text-fast")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := compiler.New(registry).Compile(definition)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RegisterWorkflow(plan); err != nil {
		t.Fatal(err)
	}
	tokenA, tokenB := strings.Repeat("a", 32), strings.Repeat("b", 32)
	auth, err := LoadAuthenticatorJSON([]byte(`{"tokens":[{"tenant":"a","token":"` + tokenA + `"},{"tenant":"b","token":"` + tokenB + `"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(ServerConfig{Store: store, Auth: auth, NetworkEnforced: true})
	if err != nil {
		t.Fatal(err)
	}
	input := "api_key=abcdefghijklmnop"
	body, _ := json.Marshal(map[string]string{"workflowDigest": plan.Digest, "text": input})
	request := httptest.NewRequest(http.MethodPost, "/v1/text-jobs", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+tokenA)
	request.Header.Set("Idempotency-Key", "text-retry-key")
	response := httptest.NewRecorder()
	server.http.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), input) || strings.Contains(response.Body.String(), "sourceDigest") {
		t.Fatal("source information in submission response")
	}
	var job Job
	if err := json.Unmarshal(response.Body.Bytes(), &job); err != nil {
		t.Fatal(err)
	}
	if job.Tenant != "a" || job.Submission.Source.Kind != "text" {
		t.Fatalf("job=%+v", job)
	}
	retry := httptest.NewRequest(http.MethodPost, "/v1/text-jobs", bytes.NewReader(body))
	retry.Header.Set("Authorization", "Bearer "+tokenA)
	retry.Header.Set("Idempotency-Key", "text-retry-key")
	replayed := httptest.NewRecorder()
	server.http.Handler.ServeHTTP(replayed, retry)
	var same Job
	if replayed.Code != http.StatusAccepted || json.Unmarshal(replayed.Body.Bytes(), &same) != nil || same.ID != job.ID {
		t.Fatalf("idempotent retry=%d %s", replayed.Code, replayed.Body.String())
	}
	changedBody, _ := json.Marshal(map[string]string{"workflowDigest": plan.Digest, "text": "different"})
	changed := httptest.NewRequest(http.MethodPost, "/v1/text-jobs", bytes.NewReader(changedBody))
	changed.Header.Set("Authorization", "Bearer "+tokenA)
	changed.Header.Set("Idempotency-Key", "text-retry-key")
	conflict := httptest.NewRecorder()
	server.http.Handler.ServeHTTP(conflict, changed)
	if conflict.Code != http.StatusConflict {
		t.Fatalf("changed retry=%d %s", conflict.Code, conflict.Body.String())
	}
	worker, err := NewWorker(WorkerConfig{Store: store, Registry: registry, NetworkEnforced: true})
	if err != nil {
		t.Fatal(err)
	}
	message, err := NewSQSMessage(store, job)
	if err != nil {
		t.Fatal(err)
	}
	messageBytes, err := json.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.ProcessSQSMessage(t.Context(), messageBytes); err != nil {
		t.Fatal(err)
	}
	if err := worker.ProcessSQSMessage(t.Context(), messageBytes); err != nil {
		t.Fatalf("terminal replay: %v", err)
	}
	finished, err := store.LoadJob(job.ID)
	if err != nil || finished.Phase != PhaseSucceeded {
		t.Fatalf("finished=%+v err=%v", finished, err)
	}
	if _, err := os.Stat(filepath.Join(store.JobDir(job.ID), "source.zip")); !os.IsNotExist(err) {
		t.Fatalf("raw source remains: %v", err)
	}
	bundle, err := audit.ReadJSON(filepath.Join(store.JobDir(job.ID), "caphe-audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Target != "text" || len(bundle.Findings) != 1 {
		t.Fatalf("bundle=%+v", bundle)
	}
	data, err := os.ReadFile(filepath.Join(store.JobDir(job.ID), "caphe-audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), input) {
		t.Fatal("raw text in bundle")
	}
	authorized := httptest.NewRequest(http.MethodGet, "/v1/jobs/"+job.ID+"/bundle", nil)
	authorized.Header.Set("Authorization", "Bearer "+tokenA)
	served := httptest.NewRecorder()
	server.http.Handler.ServeHTTP(served, authorized)
	if served.Code != http.StatusOK || !strings.Contains(served.Body.String(), "credential-assignment") || strings.Contains(served.Body.String(), input) {
		t.Fatalf("served bundle status=%d body=%s", served.Code, served.Body.String())
	}
	other := httptest.NewRequest(http.MethodGet, "/v1/jobs/"+job.ID+"/bundle", nil)
	other.Header.Set("Authorization", "Bearer "+tokenB)
	hidden := httptest.NewRecorder()
	server.http.Handler.ServeHTTP(hidden, other)
	if hidden.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant bundle status=%d", hidden.Code)
	}
}

func TestTextJobRejectsUnknownFieldsAndNonTextWorkflow(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	auth, err := LoadAuthenticatorJSON([]byte(`{"tokens":[{"tenant":"a","token":"` + strings.Repeat("a", 32) + `"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(ServerConfig{Store: store, Auth: auth})
	if err != nil {
		t.Fatal(err)
	}
	optional, err := workflow.Parse([]byte(`apiVersion: caphe.dev/v1alpha1
kind: SecurityWorkflow
metadata: {name: optional-text, version: "1"}
spec: {target: {type: repository}, tasks: [{id: text, uses: scanner.text, optional: true}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := compiler.New(adapters.DefaultRegistry()).Compile(optional)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RegisterWorkflow(plan); err != nil {
		t.Fatal(err)
	}
	optionalBody, _ := json.Marshal(map[string]string{"workflowDigest": plan.Digest, "text": "test"})
	optionalRequest := httptest.NewRequest(http.MethodPost, "/v1/text-jobs", bytes.NewReader(optionalBody))
	optionalRequest.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 32))
	optionalResponse := httptest.NewRecorder()
	server.http.Handler.ServeHTTP(optionalResponse, optionalRequest)
	if optionalResponse.Code != http.StatusBadRequest {
		t.Fatalf("optional text scanner accepted: %d", optionalResponse.Code)
	}
	for _, body := range []string{`{"workflowDigest":"x","text":"a","command":"sh"}`, `{"workflowDigest":"x","text":"a"} {}`} {
		req := httptest.NewRequest(http.MethodPost, "/v1/text-jobs", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 32))
		w := httptest.NewRecorder()
		server.http.Handler.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("body=%q status=%d", body, w.Code)
		}
	}
}
