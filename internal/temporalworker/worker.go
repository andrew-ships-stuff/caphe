// Package temporalworker runs a fixed operator-configured Caphe audit as a
// long-lived Temporal worker. Remote workflow input cannot select a target.
package temporalworker

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/adapters"
	"github.com/andrew-ships-stuff/caphe/internal/audit"
	"github.com/andrew-ships-stuff/caphe/internal/compiler"
	"github.com/andrew-ships-stuff/caphe/internal/workflow"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/worker"
	tworkflow "go.temporal.io/sdk/workflow"
)

const (
	WorkflowType = "caphe.audit.v1"
	ActivityType = "caphe.audit.execute.v1"
	DefaultQueue = "caphe-audit"
)

type Config struct {
	Address         string
	Namespace       string
	TaskQueue       string
	Target          string
	WorkflowRef     string
	OutputDir       string
	Timeout         time.Duration
	TLS             *tls.Config
	CapheVersion    string
	Registry        *adapters.Registry
	Concurrency     int
	TaskConcurrency int
}

type Summary struct {
	Status         string `json:"status"`
	BundleDigest   string `json:"bundleDigest"`
	BundleFile     string `json:"bundleFile"`
	WorkflowDigest string `json:"workflowDigest"`
	Findings       int    `json:"findings"`
	Coverage       bool   `json:"coverageComplete"`
}

type Service struct {
	config Config
	plan   *compiler.Plan
	run    func(context.Context, audit.Options) (audit.Bundle, error)
}

var queuePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func New(config Config) (*Service, error) {
	if config.Address == "" {
		config.Address = "127.0.0.1:7233"
	}
	host, _, err := net.SplitHostPort(config.Address)
	if err != nil || host == "" {
		return nil, errors.New("Temporal address must be host:port")
	}
	if ip := net.ParseIP(host); (ip == nil || !ip.IsLoopback()) && host != "localhost" && config.TLS == nil {
		return nil, errors.New("remote Temporal address requires TLS")
	}
	if config.TLS != nil {
		if config.TLS.InsecureSkipVerify || (config.TLS.MinVersion != 0 && config.TLS.MinVersion < tls.VersionTLS12) {
			return nil, errors.New("Temporal TLS must validate peers and require TLS 1.2 or newer")
		}
		config.TLS = config.TLS.Clone()
		config.TLS.MinVersion = tls.VersionTLS12
	}
	if config.Namespace == "" {
		config.Namespace = "default"
	}
	if config.TaskQueue == "" {
		config.TaskQueue = DefaultQueue
	}
	if !queuePattern.MatchString(config.TaskQueue) || !queuePattern.MatchString(config.Namespace) {
		return nil, errors.New("invalid Temporal namespace or task queue")
	}
	if config.Target == "" || config.OutputDir == "" {
		return nil, errors.New("fixed target and output directory are required")
	}
	if config.WorkflowRef == "" {
		config.WorkflowRef = "caphe:default"
	}
	if config.Timeout <= 0 || config.Timeout > 24*time.Hour {
		return nil, errors.New("audit timeout must be between one second and 24 hours")
	}
	if config.TaskConcurrency <= 0 || config.TaskConcurrency > 32 {
		return nil, errors.New("task concurrency must be between 1 and 32")
	}
	if config.Concurrency <= 0 || config.Concurrency > 16 {
		return nil, errors.New("audit concurrency must be between 1 and 16")
	}
	target, err := filepath.Abs(config.Target)
	if err != nil {
		return nil, err
	}
	target, err = filepath.EvalSymlinks(target)
	if err != nil {
		return nil, fmt.Errorf("resolve fixed target: %w", err)
	}
	stat, err := os.Stat(target)
	if err != nil || (!stat.IsDir() && !strings.EqualFold(filepath.Ext(target), ".zip")) {
		return nil, errors.New("fixed target must be a local directory or ZIP")
	}
	config.Target = target
	if err := os.MkdirAll(config.OutputDir, 0o700); err != nil {
		return nil, err
	}
	config.OutputDir, err = filepath.Abs(config.OutputDir)
	if err != nil {
		return nil, err
	}
	config.OutputDir, err = filepath.EvalSymlinks(config.OutputDir)
	if err != nil {
		return nil, err
	}
	if stat.IsDir() {
		relative, err := filepath.Rel(target, config.OutputDir)
		if err != nil {
			return nil, err
		}
		if relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator))) {
			return nil, errors.New("output directory must be outside the scanned target")
		}
	}
	if config.Registry == nil {
		config.Registry = adapters.DefaultRegistry()
	}
	definition, err := workflow.Load(config.WorkflowRef)
	if err != nil {
		return nil, err
	}
	plan, err := compiler.New(config.Registry).Compile(definition)
	if err != nil {
		return nil, err
	}
	return &Service{config: config, plan: plan, run: audit.Run}, nil
}

func summary(bundle audit.Bundle, fileName string) Summary {
	return Summary{Status: bundle.Status, BundleDigest: bundle.Digest, BundleFile: fileName, WorkflowDigest: bundle.WorkflowDigest, Findings: bundle.Metrics.Findings, Coverage: bundle.Coverage.Complete}
}

// AuditWorkflow contains only deterministic Temporal orchestration. The
// activity owns scanner execution and all filesystem I/O.
func AuditWorkflow(ctx tworkflow.Context) (Summary, error) {
	ctx = tworkflow.WithActivityOptions(ctx, tworkflow.ActivityOptions{
		StartToCloseTimeout:    24 * time.Hour,
		ScheduleToCloseTimeout: 24 * time.Hour,
		HeartbeatTimeout:       30 * time.Second,
		RetryPolicy:            &temporal.RetryPolicy{MaximumAttempts: 1},
	})
	var result Summary
	err := tworkflow.ExecuteActivity(ctx, ActivityType).Get(ctx, &result)
	return result, err
}

func (s *Service) auditActivity(ctx context.Context) (Summary, error) {
	info := activity.GetInfo(ctx)
	activity.RecordHeartbeat(ctx)
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				activity.RecordHeartbeat(ctx)
			}
		}
	}()
	defer close(done)
	return s.executeAudit(ctx, info.WorkflowExecution.ID, info.WorkflowExecution.RunID)
}

func (s *Service) executeAudit(ctx context.Context, workflowID, runID string) (Summary, error) {
	if workflowID == "" || runID == "" {
		return Summary{}, errors.New("Temporal workflow identity required")
	}
	identity := sha256.Sum256([]byte(workflowID + "\x00" + runID))
	fileName := "caphe-audit-" + hex.EncodeToString(identity[:]) + ".json"
	path := filepath.Join(s.config.OutputDir, fileName)
	if previous, err := audit.ReadJSON(path); err == nil {
		return summary(previous, fileName), nil
	} else if !os.IsNotExist(err) {
		return Summary{}, errors.New("existing audit bundle is invalid")
	}
	stateDir, err := os.MkdirTemp("", "caphe-temporal-state-")
	if err != nil {
		return Summary{}, errors.New("create audit state")
	}
	defer os.RemoveAll(stateDir)
	ctx, cancel := context.WithTimeout(ctx, s.config.Timeout)
	defer cancel()
	bundle, err := s.run(ctx, audit.Options{Target: s.config.Target, Workflow: s.config.WorkflowRef, Plan: s.plan, DataDir: stateDir, Registry: s.config.Registry, CapheVersion: s.config.CapheVersion, Concurrency: s.config.TaskConcurrency})
	if err != nil {
		return Summary{}, errors.New("audit execution failed")
	}
	temp, err := os.CreateTemp(s.config.OutputDir, ".caphe-audit-*.json")
	if err != nil {
		return Summary{}, errors.New("create bundle staging file")
	}
	tempPath := temp.Name()
	_ = temp.Close()
	defer os.Remove(tempPath)
	if err := audit.WriteJSON(tempPath, bundle); err != nil {
		return Summary{}, errors.New("write bundle staging file")
	}
	if err := os.Link(tempPath, path); err != nil {
		if !os.IsExist(err) {
			return Summary{}, errors.New("publish audit bundle")
		}
		previous, readErr := audit.ReadJSON(path)
		if readErr != nil {
			return Summary{}, errors.New("existing audit bundle is invalid")
		}
		return summary(previous, fileName), nil
	}
	return summary(bundle, fileName), nil
}

// Run connects once, registers the fixed workflow/activity pair, and polls
// until ctx is canceled or the SDK reports a fatal worker error.
func (s *Service) Run(ctx context.Context) error {
	connection, err := client.DialContext(ctx, client.Options{HostPort: s.config.Address, Namespace: s.config.Namespace, ConnectionOptions: client.ConnectionOptions{TLS: s.config.TLS}})
	if err != nil {
		return err
	}
	defer connection.Close()
	w := worker.New(connection, s.config.TaskQueue, worker.Options{MaxConcurrentActivityExecutionSize: s.config.Concurrency})
	w.RegisterWorkflowWithOptions(AuditWorkflow, tworkflow.RegisterOptions{Name: WorkflowType})
	w.RegisterActivityWithOptions(s.auditActivity, activity.RegisterOptions{Name: ActivityType})
	stop := make(chan any, 1)
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			stop <- struct{}{}
		case <-done:
		}
	}()
	err = w.Run(stop)
	close(done)
	return err
}
