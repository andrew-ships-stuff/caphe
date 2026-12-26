package sqsworker

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type fakeClient struct {
	mu             sync.Mutex
	message        Message
	reads, deletes int
}

func (*fakeClient) Send(context.Context, string, []byte, string, string) error { return nil }
func (f *fakeClient) Receive(ctx context.Context, _ string, _, _, _ int32) ([]Message, error) {
	f.mu.Lock()
	if f.reads == 0 {
		f.reads++
		f.mu.Unlock()
		return []Message{f.message}, nil
	}
	f.mu.Unlock()
	<-ctx.Done()
	return nil, ctx.Err()
}
func (f *fakeClient) Delete(context.Context, string, string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletes++
	return nil
}
func (*fakeClient) Extend(context.Context, string, string, int32) error { return nil }

func TestPollerAcknowledgesOnlyCompletedJobs(t *testing.T) {
	for _, failed := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		client := &fakeClient{message: Message{Body: []byte(`{}`), ReceiptHandle: "receipt"}}
		processed := make(chan struct{})
		poller := Poller{Client: client, QueueURL: "https://sqs.us-east-1.amazonaws.com/123456789012/jobs", Concurrency: 1, Visibility: time.Minute, Process: func(context.Context, []byte) error {
			defer close(processed)
			if failed {
				return errors.New("retry")
			}
			return nil
		}}
		done := make(chan error, 1)
		go func() { done <- poller.Run(ctx) }()
		select {
		case <-processed:
		case <-time.After(3 * time.Second):
			t.Fatal("message not processed")
		}
		deadline := time.Now().Add(3 * time.Second)
		for {
			client.mu.Lock()
			deletes := client.deletes
			client.mu.Unlock()
			if failed || deletes == 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("completed message not deleted")
			}
			time.Sleep(time.Millisecond)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		client.mu.Lock()
		deletes := client.deletes
		client.mu.Unlock()
		if (deletes == 1) == failed {
			t.Fatalf("failed=%v deletes=%d", failed, deletes)
		}
	}
}

func TestQueueValidationAndFIFOConcurrency(t *testing.T) {
	for _, value := range []string{"http://sqs.us-east-1.amazonaws.com/123456789012/jobs", "https://user@sqs.us-east-1.amazonaws.com/123456789012/jobs", "https://sqs.us-east-1.amazonaws.com/123456789012/jobs?x=1", "https://evil.example/123456789012/jobs"} {
		if err := ValidateQueueURL(value); err == nil {
			t.Fatalf("accepted %q", value)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	poller := Poller{Client: &fakeClient{}, Process: func(context.Context, []byte) error { return nil }, QueueURL: "https://sqs.us-east-1.amazonaws.com/123456789012/jobs.fifo", Concurrency: 2, Visibility: time.Minute}
	if err := poller.Run(ctx); err == nil {
		t.Fatal("FIFO concurrency accepted")
	}
}
