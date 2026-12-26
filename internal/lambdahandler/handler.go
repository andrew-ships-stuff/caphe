package lambdahandler

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/aws/aws-lambda-go/events"
)

type Processor interface {
	ProcessSQSMessage(context.Context, []byte) error
}

type Handler struct{ Processor Processor }

const maxConcurrentRecords = 4

func (h Handler) Handle(ctx context.Context, event events.SQSEvent) (events.SQSEventResponse, error) {
	if h.Processor == nil {
		return events.SQSEventResponse{}, fmt.Errorf("SQS message processor is required")
	}
	response := events.SQSEventResponse{BatchItemFailures: []events.SQSBatchItemFailure{}}
	fifo := false
	for _, record := range event.Records {
		if record.MessageId == "" {
			return events.SQSEventResponse{}, fmt.Errorf("SQS record has no message ID")
		}
		fifo = fifo || record.Attributes["MessageGroupId"] != ""
	}
	if !fifo {
		failures := make([]bool, len(event.Records))
		semaphore := make(chan struct{}, maxConcurrentRecords)
		var group sync.WaitGroup
		for i, record := range event.Records {
			semaphore <- struct{}{}
			group.Add(1)
			go func() {
				defer group.Done()
				defer func() { <-semaphore }()
				failures[i] = processRecord(ctx, h.Processor, record)
			}()
		}
		group.Wait()
		for i, failed := range failures {
			if failed {
				response.BatchItemFailures = append(response.BatchItemFailures, events.SQSBatchItemFailure{ItemIdentifier: event.Records[i].MessageId})
			}
		}
		return response, nil
	}
	fifoStopped := false
	for _, record := range event.Records {
		if fifoStopped {
			response.BatchItemFailures = append(response.BatchItemFailures, events.SQSBatchItemFailure{ItemIdentifier: record.MessageId})
			continue
		}
		if processRecord(ctx, h.Processor, record) {
			response.BatchItemFailures = append(response.BatchItemFailures, events.SQSBatchItemFailure{ItemIdentifier: record.MessageId})
			fifoStopped = true
		}
	}
	return response, nil
}

func processRecord(ctx context.Context, processor Processor, record events.SQSMessage) bool {
	return !strings.EqualFold(record.EventSource, "aws:sqs") || record.Body == "" || ctx.Err() != nil || processor.ProcessSQSMessage(ctx, []byte(record.Body)) != nil
}
