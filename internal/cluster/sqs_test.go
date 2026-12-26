package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andrew-ships-stuff/caphe/internal/adapters"
	"github.com/andrew-ships-stuff/caphe/internal/compiler"
	"github.com/andrew-ships-stuff/caphe/internal/workflow"
)

type testQueuePublisher struct {
	calls int
	fail  bool
}

func (p *testQueuePublisher) PublishJob(_ context.Context, _ Job) error {
	p.calls++
	if p.fail {
		return errors.New("SQS unavailable")
	}
	return nil
}

func TestSQSMessageScopeAndDuplicate(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	registry := adapters.DefaultRegistry()
	definition, err := workflow.Parse([]byte(`apiVersion: caphe.dev/v1alpha1
kind: SecurityWorkflow
metadata: {name: sqs-test, version: "1"}
spec: {target: {type: repository}, tasks: [{id: normalize, uses: core.normalize}]}
`))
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
	file, err := os.Open(zipFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	job, err := store.CreateJob("tenant", Submission{WorkflowDigest: plan.Digest, Source: Source{Kind: "archive"}, Limits: Limits{CPUMillis: 1000, MemoryBytes: 1 << 30, TimeoutSeconds: 30, Network: "disabled"}}, file, true)
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	message, err := NewSQSMessage(store, job)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSQSMessage(append(body, []byte(` {}`)...)); err == nil {
		t.Fatal("trailing JSON accepted")
	}
	if _, err := ParseSQSMessage([]byte(strings.Replace(string(body), `"tenant":"tenant"`, `"tenant":"other"`, 1))); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSQSMessage([]byte(strings.Replace(string(body), `"jobId"`, `"extra"`, 1))); err == nil {
		t.Fatal("unknown field accepted")
	}
	worker, err := NewWorker(WorkerConfig{Store: store, Registry: registry, NetworkEnforced: true})
	if err != nil {
		t.Fatal(err)
	}
	changed := message
	changed.Tenant = "other"
	invalid, _ := json.Marshal(changed)
	if err := worker.ProcessSQSMessage(context.Background(), invalid); err == nil {
		t.Fatal("cross-tenant message accepted")
	}
	changed = message
	changed.ImmutableRef = "sha256:" + strings.Repeat("0", 64)
	invalid, _ = json.Marshal(changed)
	if err := worker.ProcessSQSMessage(context.Background(), invalid); err == nil {
		t.Fatal("tampered reference accepted")
	}
	if err := worker.ProcessSQSMessage(context.Background(), body); err != nil {
		t.Fatal(err)
	}
	completed, err := store.LoadJob(job.ID)
	if err != nil || completed.Phase != PhaseSucceeded {
		t.Fatalf("completed=%+v err=%v", completed, err)
	}
	if err := worker.ProcessSQSMessage(context.Background(), body); err != nil {
		t.Fatalf("duplicate delivery: %v", err)
	}
}

func TestSQSSubmissionRepublishesIdempotentJob(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	registry := adapters.DefaultRegistry()
	definition, err := workflow.Parse([]byte(`apiVersion: caphe.dev/v1alpha1
kind: SecurityWorkflow
metadata: {name: sqs-server-test, version: "1"}
spec: {target: {type: repository}, tasks: [{id: normalize, uses: core.normalize}]}
`))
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
	authPath := filepath.Join(t.TempDir(), "auth.json")
	token := strings.Repeat("a", 32)
	if err := os.WriteFile(authPath, []byte(`{"tokens":[{"tenant":"tenant","token":"`+token+`"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	auth, err := LoadAuthenticator(authPath, false)
	if err != nil {
		t.Fatal(err)
	}
	publisher := &testQueuePublisher{fail: true}
	server, err := NewServer(ServerConfig{Store: store, Auth: auth, NetworkEnforced: true, QueuePublisher: publisher})
	if err != nil {
		t.Fatal(err)
	}
	noKey := httptest.NewRequest(http.MethodPost, "/v1/jobs", strings.NewReader(`{}`))
	noKey.Header.Set("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()
	server.http.Handler.ServeHTTP(recorder, noKey)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("missing key status=%d", recorder.Code)
	}
	httpServer := httptest.NewServer(server.http.Handler)
	defer httpServer.Close()
	client, err := NewClient(httpServer.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	submission := Submission{WorkflowDigest: plan.Digest, Source: Source{Kind: "archive"}, Limits: Limits{Network: "disabled"}}
	archive := zipFixture(t)
	if _, err := client.SubmitWithKey(t.Context(), submission, archive, "sqs-retry-key"); err == nil {
		t.Fatal("queue publish failure was hidden")
	}
	if publisher.calls != 1 {
		t.Fatalf("publish calls=%d", publisher.calls)
	}
	publisher.fail = false
	job, err := client.SubmitWithKey(t.Context(), submission, archive, "sqs-retry-key")
	if err != nil || publisher.calls != 2 {
		t.Fatalf("replay job=%+v calls=%d err=%v", job, publisher.calls, err)
	}
	jobs, err := store.ListJobs("tenant", "", 10)
	if err != nil || len(jobs.Jobs) != 1 || jobs.Jobs[0].ID != job.ID {
		t.Fatalf("durable jobs=%+v err=%v", jobs, err)
	}
}
