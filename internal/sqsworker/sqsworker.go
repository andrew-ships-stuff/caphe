package sqsworker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/cluster"
)

var sqsHost = regexp.MustCompile(`^sqs(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?$`)
var sqsPath = regexp.MustCompile(`^/[0-9]{12}/[A-Za-z0-9_-]{1,80}(?:\.fifo)?$`)

type Message struct {
	Body          []byte
	ReceiptHandle string
}

type Client interface {
	Send(context.Context, string, []byte, string, string) error
	Receive(context.Context, string, int32, int32, int32) ([]Message, error)
	Delete(context.Context, string, string) error
	Extend(context.Context, string, string, int32) error
}

type Publisher struct {
	Client   Client
	QueueURL string
	Store    *cluster.Store
}

func ValidateQueueURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || !sqsHost.MatchString(parsed.Hostname()) || parsed.Port() != "" || !sqsPath.MatchString(parsed.EscapedPath()) || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("SQS queue URL must be a regional AWS HTTPS queue URL")
	}
	return nil
}

func (p Publisher) PublishJob(ctx context.Context, job cluster.Job) error {
	if p.Client == nil || p.Store == nil {
		return fmt.Errorf("SQS publisher requires client and store")
	}
	if err := ValidateQueueURL(p.QueueURL); err != nil {
		return err
	}
	message, err := cluster.NewSQSMessage(p.Store, job)
	if err != nil {
		return err
	}
	body, err := json.Marshal(message)
	if err != nil {
		return err
	}
	group, dedup := "", ""
	if strings.HasSuffix(urlHostPath(p.QueueURL), ".fifo") {
		group = message.Tenant
		dedup = strings.TrimPrefix(message.ImmutableRef, "sha256:")
	}
	return p.Client.Send(ctx, p.QueueURL, body, group, dedup)
}

func urlHostPath(raw string) string {
	parsed, _ := url.Parse(raw)
	return parsed.Path
}

type Poller struct {
	Client      Client
	QueueURL    string
	Process     func(context.Context, []byte) error
	Concurrency int
	Visibility  time.Duration
	WaitTime    time.Duration
	Log         io.Writer
}

func (p Poller) Run(ctx context.Context) error {
	if p.Client == nil || p.Process == nil {
		return fmt.Errorf("SQS poller requires client and processor")
	}
	if err := ValidateQueueURL(p.QueueURL); err != nil {
		return err
	}
	if p.Concurrency <= 0 || p.Concurrency > 32 {
		return fmt.Errorf("SQS concurrency must be between 1 and 32")
	}
	if strings.HasSuffix(urlHostPath(p.QueueURL), ".fifo") && p.Concurrency != 1 {
		return fmt.Errorf("FIFO SQS queue requires concurrency 1 to preserve ordering")
	}
	if p.Visibility < 30*time.Second || p.Visibility > 12*time.Hour || p.WaitTime < 0 || p.WaitTime > 20*time.Second {
		return fmt.Errorf("SQS visibility or wait time is out of bounds")
	}
	sem := make(chan struct{}, p.Concurrency)
	var group sync.WaitGroup
	defer group.Wait()
	for ctx.Err() == nil {
		available := cap(sem) - len(sem)
		if available == 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(100 * time.Millisecond):
				continue
			}
		}
		if available > 10 {
			available = 10
		}
		messages, err := p.Client.Receive(ctx, p.QueueURL, int32(available), int32(p.WaitTime/time.Second), int32(p.Visibility/time.Second))
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if len(messages) > available {
			return fmt.Errorf("SQS client returned more messages than requested")
		}
		for _, message := range messages {
			if message.ReceiptHandle == "" || len(message.Body) == 0 || len(message.Body) > 1024 {
				return fmt.Errorf("SQS client returned an invalid message")
			}
			sem <- struct{}{}
			group.Add(1)
			go func(message Message) {
				defer group.Done()
				defer func() { <-sem }()
				p.processMessage(ctx, message)
			}(message)
		}
	}
	return nil
}

func (p Poller) processMessage(parent context.Context, message Message) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := make(chan struct{})
	visibilityDone := make(chan error, 1)
	go func() {
		interval := p.Visibility / 3
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				visibilityDone <- nil
				return
			case <-ctx.Done():
				visibilityDone <- ctx.Err()
				return
			case <-ticker.C:
				if err := p.Client.Extend(ctx, p.QueueURL, message.ReceiptHandle, int32(p.Visibility/time.Second)); err != nil {
					cancel()
					visibilityDone <- err
					return
				}
			}
		}
	}()
	err := p.Process(ctx, message.Body)
	close(stop)
	visibilityErr := <-visibilityDone
	if err != nil || visibilityErr != nil {
		if p.Log != nil {
			fmt.Fprintf(p.Log, "SQS job not acknowledged: process=%v visibility=%v\n", err, visibilityErr)
		}
		return
	}
	if err := p.Client.Delete(parent, p.QueueURL, message.ReceiptHandle); err != nil && p.Log != nil {
		fmt.Fprintf(p.Log, "SQS message delete failed: %v\n", err)
	}
}
