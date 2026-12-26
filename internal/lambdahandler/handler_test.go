package lambdahandler

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-lambda-go/events"
)

type fakeProcessor struct {
	mu     sync.Mutex
	seen   []string
	failOn string
}

func (f *fakeProcessor) ProcessSQSMessage(_ context.Context, body []byte) error {
	f.mu.Lock()
	f.seen = append(f.seen, string(body))
	f.mu.Unlock()
	if string(body) == f.failOn {
		return errors.New("failed")
	}
	return nil
}

type countingProcessor struct {
	active atomic.Int32
	peak   atomic.Int32
}

func (p *countingProcessor) ProcessSQSMessage(_ context.Context, _ []byte) error {
	active := p.active.Add(1)
	for {
		peak := p.peak.Load()
		if active <= peak || p.peak.CompareAndSwap(peak, active) {
			break
		}
	}
	time.Sleep(10 * time.Millisecond)
	p.active.Add(-1)
	return nil
}

func TestStandardBatchReportsOnlyFailedRecords(t *testing.T) {
	processor := &fakeProcessor{failOn: "fail"}
	response, err := (Handler{Processor: processor}).Handle(t.Context(), events.SQSEvent{Records: []events.SQSMessage{
		{MessageId: "first", EventSource: "aws:sqs", Body: "ok"},
		{MessageId: "second", EventSource: "aws:sqs", Body: "fail"},
		{MessageId: "third", EventSource: "aws:sqs", Body: "ok-again"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(response.BatchItemFailures) != 1 || response.BatchItemFailures[0].ItemIdentifier != "second" {
		t.Fatalf("partial failure response: %+v", response)
	}
	if len(processor.seen) != 3 {
		t.Fatalf("processed %d records, want 3", len(processor.seen))
	}
}

func TestFIFOStopsAfterFirstFailure(t *testing.T) {
	processor := &fakeProcessor{failOn: "fail"}
	response, err := (Handler{Processor: processor}).Handle(t.Context(), events.SQSEvent{Records: []events.SQSMessage{
		{MessageId: "first", EventSource: "aws:sqs", Body: "ok", Attributes: map[string]string{"MessageGroupId": "group"}},
		{MessageId: "second", EventSource: "aws:sqs", Body: "fail", Attributes: map[string]string{"MessageGroupId": "group"}},
		{MessageId: "third", EventSource: "aws:sqs", Body: "unprocessed", Attributes: map[string]string{"MessageGroupId": "group"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(processor.seen) != 2 || len(response.BatchItemFailures) != 2 || response.BatchItemFailures[0].ItemIdentifier != "second" || response.BatchItemFailures[1].ItemIdentifier != "third" {
		t.Fatalf("FIFO response=%+v processed=%+v", response, processor.seen)
	}
}

func TestMissingMessageIDFailsWholeBatch(t *testing.T) {
	processor := &fakeProcessor{}
	_, err := (Handler{Processor: processor}).Handle(t.Context(), events.SQSEvent{Records: []events.SQSMessage{{MessageId: "", EventSource: "aws:sqs", Body: "payload"}}})
	if err == nil || len(processor.seen) != 0 {
		t.Fatalf("missing ID result: err=%v processed=%+v", err, processor.seen)
	}
}

func TestInvalidEventRecordIsRetried(t *testing.T) {
	processor := &fakeProcessor{}
	response, err := (Handler{Processor: processor}).Handle(t.Context(), events.SQSEvent{Records: []events.SQSMessage{{MessageId: "wrong-source", EventSource: "aws:sns", Body: "payload"}}})
	if err != nil || len(processor.seen) != 0 || len(response.BatchItemFailures) != 1 {
		t.Fatalf("invalid source response=%+v err=%v", response, err)
	}
}

func TestStandardBatchConcurrencyIsBounded(t *testing.T) {
	processor := &countingProcessor{}
	records := make([]events.SQSMessage, 20)
	for i := range records {
		records[i] = events.SQSMessage{MessageId: string(rune('a' + i)), EventSource: "aws:sqs", Body: "job"}
	}
	response, err := (Handler{Processor: processor}).Handle(t.Context(), events.SQSEvent{Records: records})
	if err != nil || len(response.BatchItemFailures) != 0 {
		t.Fatalf("response=%+v err=%v", response, err)
	}
	if peak := processor.peak.Load(); peak < 2 || peak > maxConcurrentRecords {
		t.Fatalf("peak concurrency=%d", peak)
	}
}
