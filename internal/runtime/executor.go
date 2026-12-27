package runtime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/adapters"
	"github.com/andrew-ships-stuff/caphe/internal/artifacts"
	"github.com/andrew-ships-stuff/caphe/internal/compiler"
	"github.com/andrew-ships-stuff/caphe/internal/findings"
	"github.com/andrew-ships-stuff/caphe/internal/storage"
	"github.com/andrew-ships-stuff/caphe/internal/workflow"
)

type TaskStatus string

const (
	StatusPending   TaskStatus = "pending"
	StatusRunning   TaskStatus = "running"
	StatusSucceeded TaskStatus = "succeeded"
	StatusFailed    TaskStatus = "failed"
	StatusSkipped   TaskStatus = "skipped"
)

type TaskResult struct {
	ID             string                     `json:"id"`
	Uses           string                     `json:"uses,omitempty"`
	Status         TaskStatus                 `json:"status"`
	Attempts       int                        `json:"attempts"`
	ArtifactDigest string                     `json:"artifactDigest,omitempty"`
	DurationMillis int64                      `json:"durationMillis"`
	ErrorClass     string                     `json:"errorClass,omitempty"`
	Error          string                     `json:"error,omitempty"`
	FindingCount   int                        `json:"findingCount"`
	ToolVersion    string                     `json:"toolVersion,omitempty"`
	RulePack       *compiler.RulePackIdentity `json:"rulePack,omitempty"`
	Reused         bool                       `json:"reused,omitempty"`
}

type TaskEvent struct {
	Task   compiler.PlanTask
	Result TaskResult
	Done   bool
}

type ProgressFunc func(TaskEvent)

type Manifest struct {
	ExecutionID    string       `json:"executionId"`
	WorkflowDigest string       `json:"workflowDigest"`
	Target         string       `json:"target"`
	Status         string       `json:"status"`
	Tasks          []TaskResult `json:"tasks"`
	FindingCount   int          `json:"findingCount"`
}
type Executor struct {
	registry    *adapters.Registry
	artifacts   *artifacts.Store
	db          *storage.Store
	concurrency int
	progress    ProgressFunc
}

func New(reg *adapters.Registry, as *artifacts.Store, db *storage.Store, concurrency int) *Executor {
	if concurrency < 1 {
		concurrency = 1
	}
	return &Executor{registry: reg, artifacts: as, db: db, concurrency: concurrency}
}

func (e *Executor) WithProgress(progress ProgressFunc) *Executor {
	e.progress = progress
	return e
}

func (e *Executor) report(event TaskEvent) {
	if e.progress != nil {
		e.progress(event)
	}
}

func (e *Executor) Run(ctx context.Context, plan *compiler.Plan, target string) (Manifest, error) {
	return e.run(ctx, plan, target, "")
}

func (e *Executor) Resume(ctx context.Context, plan *compiler.Plan, target, executionID string) (Manifest, error) {
	if executionID == "" {
		return Manifest{}, fmt.Errorf("resume requires an execution ID")
	}
	return e.run(ctx, plan, target, executionID)
}

func (e *Executor) run(ctx context.Context, plan *compiler.Plan, target, resumeID string) (Manifest, error) {
	if err := compiler.ValidateLock(plan, e.registry); err != nil {
		return Manifest{}, err
	}
	abs, err := filepath.Abs(target)
	if err != nil {
		return Manifest{}, err
	}
	info, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return Manifest{}, fmt.Errorf("resolve target: %w", err)
	}
	abs = info
	targetDigest, snapshotErr := targetSnapshot(abs)
	var id string
	oldTasks := map[string]storage.TaskCheckpoint{}
	if resumeID == "" {
		id, err = executionID()
		if err != nil {
			return Manifest{}, err
		}
	} else {
		id = resumeID
		checkpoint, err := e.db.GetExecutionCheckpoint(ctx, id)
		if err != nil {
			return Manifest{}, err
		}
		if snapshotErr != nil || targetDigest == "" || checkpoint.TargetDigest == "" {
			return Manifest{}, fmt.Errorf("target snapshot unavailable; execution cannot resume")
		}
		if checkpoint.WorkflowDigest != plan.Digest || checkpoint.Target != abs || checkpoint.TargetDigest != targetDigest {
			return Manifest{}, fmt.Errorf("lock or target changed; execution cannot resume")
		}
		oldTasks, err = e.db.ListTaskCheckpoints(ctx, id)
		if err != nil {
			return Manifest{}, err
		}
	}
	m := Manifest{ExecutionID: id, WorkflowDigest: plan.Digest, Target: abs, Status: "running"}
	if resumeID == "" {
		if err := e.db.BeginCheckpointExecution(ctx, id, plan.Digest, abs, targetDigest); err != nil {
			return m, err
		}
	} else if err := e.db.ReopenExecution(ctx, id); err != nil {
		return m, err
	}
	states := map[string]TaskResult{}
	artPaths := map[string]string{}
	findingsByTask := map[string][]findings.Finding{}
	identities := map[string]string{}
	toolVersions := map[string]string{}
	var persistenceErr error
	planTasks := map[string]compiler.PlanTask{}
	for _, t := range plan.Tasks {
		planTasks[t.ID] = t
		states[t.ID] = TaskResult{ID: t.ID, Uses: t.Uses, Status: StatusPending, RulePack: t.RulePack}
	}
	remaining := len(plan.Tasks)
	for remaining > 0 {
		ready := []compiler.PlanTask{}
		progressed := false
		for _, t := range plan.Tasks {
			if states[t.ID].Status != StatusPending {
				continue
			}
			depsDone := true
			hardFailure := false
			optionalSet := map[string]bool{}
			for _, n := range t.OptionalNeeds {
				optionalSet[n] = true
			}
			for _, n := range t.Needs {
				s := states[n].Status
				if s == StatusPending || s == StatusRunning {
					depsDone = false
				}
				if (s == StatusFailed || s == StatusSkipped) && !optionalSet[n] {
					hardFailure = true
				}
			}
			if hardFailure {
				r := states[t.ID]
				r.Status = StatusSkipped
				r.ErrorClass = "dependency_failed"
				r.Error = "required dependency did not succeed"
				states[t.ID] = r
				remaining--
				progressed = true
				if err := e.db.SaveTask(ctx, id, t.ID, string(r.Status), 0, "", r.ErrorClass, r.Error, 0); err != nil && persistenceErr == nil {
					persistenceErr = err
				}
				e.report(TaskEvent{Task: t, Result: r, Done: true})
			} else if depsDone {
				identity, version := taskReuseIdentity(ctx, e.registry, t, targetDigest, states)
				identities[t.ID] = identity
				toolVersions[t.ID] = version
				if old, ok := oldTasks[t.ID]; ok && old.Status == string(StatusSucceeded) && identity != "" && old.ReuseIdentity == identity {
					path, artifactErr := e.artifacts.VerifiedPath(old.ArtifactDigest)
					if artifactErr == nil {
						fs, findingsErr := e.db.ListFindingsForTask(ctx, id, t.ID)
						if findingsErr == nil {
							r := TaskResult{ID: t.ID, Uses: t.Uses, Status: StatusSucceeded, Attempts: old.Attempts, ArtifactDigest: old.ArtifactDigest, DurationMillis: old.DurationMillis, FindingCount: len(fs), ToolVersion: version, RulePack: t.RulePack, Reused: true}
							states[t.ID] = r
							artPaths[t.ID] = path
							findingsByTask[t.ID] = fs
							remaining--
							progressed = true
							e.report(TaskEvent{Task: t, Result: r, Done: true})
							continue
						}
					}
				}
				ready = append(ready, t)
			}
		}
		if len(ready) == 0 {
			if progressed {
				continue
			}
			if remaining > 0 {
				break
			}
			continue
		}
		sort.Slice(ready, func(i, j int) bool { return ready[i].ID < ready[j].ID })
		sem := make(chan struct{}, e.concurrency)
		var wg sync.WaitGroup
		var mu sync.Mutex
		for _, t := range ready {
			t := t
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				mu.Lock()
				r := states[t.ID]
				r.Status = StatusRunning
				states[t.ID] = r
				e.report(TaskEvent{Task: t, Result: r})
				inputs := map[string]string{}
				var evidence []findings.Finding
				visited := map[string]bool{}
				var collect func(string)
				collect = func(id string) {
					if visited[id] {
						return
					}
					visited[id] = true
					evidence = append(evidence, findingsByTask[id]...)
					for _, parent := range planTasks[id].Needs {
						collect(parent)
					}
				}
				for _, parent := range t.Needs {
					collect(parent)
				}
				for key, value := range t.With {
					ref, ok := value.(string)
					if !ok {
						continue
					}
					producer, output, ok := compiler.ParseReference(ref)
					if !ok {
						continue
					}
					if output == "sbom" {
						inputs[key] = artPaths[producer]
					}
				}
				mu.Unlock()
				result, path, fs := e.runTask(ctx, t, abs, inputs, evidence)
				result.RulePack = t.RulePack
				if old, ok := oldTasks[t.ID]; ok {
					result.Attempts += old.Attempts
				}
				if result.ToolVersion == "" {
					result.ToolVersion = toolVersions[t.ID]
				}
				identity := identities[t.ID]
				if result.Status != StatusSucceeded {
					identity = ""
				}
				saveErr := e.db.SaveTaskCheckpoint(ctx, id, t.ID, string(result.Status), result.Attempts, result.ArtifactDigest, identity, result.ErrorClass, result.Error, time.Duration(result.DurationMillis)*time.Millisecond, fs)
				mu.Lock()
				if saveErr != nil {
					if persistenceErr == nil {
						persistenceErr = saveErr
					}
					result.Status = StatusFailed
					result.ErrorClass = "persistence_error"
					result.Error = "task evidence could not be persisted"
					result.ArtifactDigest = ""
					result.FindingCount = 0
					path = ""
					fs = nil
				}
				states[t.ID] = result
				if path != "" {
					artPaths[t.ID] = path
				}
				findingsByTask[t.ID] = fs
				mu.Unlock()
				e.report(TaskEvent{Task: t, Result: result, Done: true})
			}()
		}
		wg.Wait()
		remaining -= len(ready)
	}
	failed := false
	incomplete := false
	for _, t := range plan.Tasks {
		r := states[t.ID]
		m.Tasks = append(m.Tasks, r)
		m.FindingCount += r.FindingCount
		if strings.HasPrefix(t.Uses, "scanner.") && r.Status != StatusSucceeded {
			incomplete = true
		}
		if r.Status == StatusFailed && !t.Optional {
			failed = true
		}
		if r.Status == StatusPending || r.Status == StatusRunning {
			failed = true
		}
	}
	if persistenceErr != nil {
		failed = true
	}
	targetChanged := false
	if targetDigest != "" {
		finalDigest, err := targetSnapshot(abs)
		if err != nil || finalDigest != targetDigest {
			targetChanged = true
			failed = true
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := e.db.InvalidateExecutionCheckpoint(cleanupCtx, id); err != nil {
				return m, fmt.Errorf("invalidate changed-target checkpoint: %w", err)
			}
		}
	}
	if failed {
		m.Status = "partial_failure"
	} else if incomplete {
		m.Status = "incomplete"
	} else {
		m.Status = "succeeded"
	}
	if err := e.db.FinishExecution(ctx, id, m.Status, m); err != nil {
		return m, fmt.Errorf("finish execution: %w", err)
	}
	if persistenceErr != nil {
		return m, fmt.Errorf("persist task evidence: %w", persistenceErr)
	}
	if targetChanged {
		return m, fmt.Errorf("target changed during execution; checkpoint cannot resume")
	}
	if failed {
		return m, fmt.Errorf("execution completed with required task failures")
	}
	return m, nil
}

func (e *Executor) runTask(parent context.Context, t compiler.PlanTask, target string, inputs map[string]string, evidence []findings.Finding) (TaskResult, string, []findings.Finding) {
	r := TaskResult{ID: t.ID, Uses: t.Uses, Status: StatusFailed}
	a, _ := e.registry.Get(t.Uses)
	cfg, _ := workflow.RawConfig(t.With)
	start := time.Now()
	var last error
	var res adapters.Result
	for attempt := 1; attempt <= t.Runtime.Retries+1; attempt++ {
		r.Attempts = attempt
		ctx, cancel := context.WithTimeout(parent, time.Duration(t.Runtime.TimeoutSeconds)*time.Second)
		res, last = a.Execute(ctx, adapters.Request{Evidence: evidence, Target: target, Config: cfg, Inputs: inputs, Timeout: time.Duration(t.Runtime.TimeoutSeconds) * time.Second, MaxOutput: 64 << 20})
		cancel()
		if last == nil {
			break
		}
		if attempt <= t.Runtime.Retries {
			timer := time.NewTimer(time.Duration(t.Runtime.BackoffMillis) * time.Millisecond * time.Duration(1<<(attempt-1)))
			select {
			case <-parent.Done():
				timer.Stop()
				last = parent.Err()
				attempt = t.Runtime.Retries + 1
			case <-timer.C:
			}
		}
	}
	r.DurationMillis = time.Since(start).Milliseconds()
	r.ToolVersion = res.Version
	if last != nil {
		r.ErrorClass = classify(last)
		r.Error = last.Error()
		if t.Optional && r.ErrorClass == "tool_unavailable" {
			r.Status = StatusSkipped
		} else {
			r.Status = StatusFailed
		}
		return r, "", nil
	}
	digest, path, err := e.artifacts.Put(res.Raw)
	if err != nil {
		r.ErrorClass = "artifact_error"
		r.Error = err.Error()
		return r, "", nil
	}
	for i := range res.Findings.Findings {
		res.Findings.Findings[i].ArtifactDigest = digest
	}
	r.Status = StatusSucceeded
	r.ArtifactDigest = digest
	r.FindingCount = len(res.Findings.Findings)
	r.ToolVersion = res.Version
	return r, path, res.Findings.Findings
}
func classify(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, adapters.ErrOutputLimit):
		return "output_limit"
	case errors.Is(err, exec.ErrNotFound):
		return "tool_unavailable"
	default:
		return "tool_error"
	}
}
func executionID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "exec-" + hex.EncodeToString(b), nil
}
