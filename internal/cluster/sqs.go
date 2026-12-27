package cluster

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const SQSMessageSchema = "caphe.dev/cluster/sqs/v1"
const maxSQSMessageBytes = 1024
const maxSQSArchiveBytes = 4 << 30

type SQSMessage struct {
	SchemaVersion string `json:"schemaVersion"`
	JobID         string `json:"jobId"`
	Tenant        string `json:"tenant"`
	ImmutableRef  string `json:"immutableRef"`
}

func NewSQSMessage(store *Store, job Job) (SQSMessage, error) {
	if store == nil || !validJobID(job.ID) || !validTenant(job.Tenant) || !digestPattern.MatchString(job.Submission.WorkflowDigest) {
		return SQSMessage{}, fmt.Errorf("invalid SQS job identity")
	}
	stored, err := store.LoadJob(job.ID)
	if err != nil {
		return SQSMessage{}, err
	}
	if stored.Tenant != job.Tenant || stored.Submission.WorkflowDigest != job.Submission.WorkflowDigest {
		return SQSMessage{}, fmt.Errorf("SQS job identity changed")
	}
	ref, err := sqsJobReference(store, stored)
	if err != nil {
		return SQSMessage{}, err
	}
	return SQSMessage{SchemaVersion: SQSMessageSchema, JobID: stored.ID, Tenant: stored.Tenant, ImmutableRef: ref}, nil
}

func ParseSQSMessage(body []byte) (SQSMessage, error) {
	if len(body) == 0 || len(body) > maxSQSMessageBytes {
		return SQSMessage{}, fmt.Errorf("SQS message exceeds bounds")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var message SQSMessage
	if err := decoder.Decode(&message); err != nil {
		return SQSMessage{}, fmt.Errorf("invalid SQS message: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return SQSMessage{}, fmt.Errorf("SQS message has trailing content")
	}
	if message.SchemaVersion != SQSMessageSchema || !validJobID(message.JobID) || !validTenant(message.Tenant) || !digestPattern.MatchString(message.ImmutableRef) {
		return SQSMessage{}, fmt.Errorf("invalid SQS message scope")
	}
	return message, nil
}

func sqsJobReference(store *Store, job Job) (string, error) {
	if job.Submission.Source.Archive != "source.zip" {
		return "", fmt.Errorf("SQS job has no immutable source snapshot")
	}
	if job.SourceDigest != "" && !digestPattern.MatchString("sha256:"+job.SourceDigest) {
		return "", fmt.Errorf("SQS job has invalid source digest")
	}
	file, err := os.Open(filepath.Join(store.JobDir(job.ID), "source.zip"))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) || job.Submission.Source.Kind != "text" || (job.Phase != PhaseSucceeded && job.Phase != PhaseFailed) || job.SourceDigest == "" {
			return "", err
		}
	}
	sourceDigest := job.SourceDigest
	if file != nil {
		defer file.Close()
		info, err := file.Stat()
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > maxSQSArchiveBytes {
			return "", fmt.Errorf("SQS source snapshot exceeds bounds")
		}
		sourceHash := sha256.New()
		n, err := io.Copy(sourceHash, file)
		if err != nil || n != info.Size() {
			return "", fmt.Errorf("SQS source snapshot changed while hashing")
		}
		actual := hex.EncodeToString(sourceHash.Sum(nil))
		if sourceDigest != "" && sourceDigest != actual {
			return "", fmt.Errorf("SQS source snapshot digest mismatch")
		}
		sourceDigest = actual
	}
	h := sha256.New()
	for _, part := range []string{"caphe-sqs-job-reference-v1", job.Tenant, job.ID, job.Submission.WorkflowDigest, sourceDigest} {
		_, _ = io.WriteString(h, part)
		_, _ = h.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func (w *Worker) ProcessSQSMessage(ctx context.Context, body []byte) error {
	message, err := ParseSQSMessage(body)
	if err != nil {
		return err
	}
	job, err := w.config.Store.LoadJob(message.JobID)
	if err != nil {
		return err
	}
	if job.Tenant != message.Tenant {
		return fmt.Errorf("SQS job tenant mismatch")
	}
	ref, err := sqsJobReference(w.config.Store, job)
	if err != nil {
		return err
	}
	if ref != message.ImmutableRef {
		return fmt.Errorf("SQS job reference mismatch")
	}
	if job.Phase == PhaseSucceeded || job.Phase == PhaseFailed {
		return nil
	}
	if err := w.config.Store.RequeueStale(w.config.LeaseTimeout); err != nil {
		return err
	}
	lease, claimed, err := w.config.Store.ClaimID(w.config.ID, message.JobID)
	if errors.Is(err, ErrNotFound) {
		current, loadErr := w.config.Store.LoadJob(message.JobID)
		if loadErr == nil && (current.Phase == PhaseSucceeded || current.Phase == PhaseFailed) {
			return nil
		}
		return fmt.Errorf("SQS job is not claimable")
	}
	if err != nil {
		return err
	}
	if claimed.Tenant != message.Tenant || claimed.Submission.WorkflowDigest != job.Submission.WorkflowDigest {
		w.fail(lease, "SQS job scope changed before claim")
		return fmt.Errorf("SQS job scope changed before claim")
	}
	w.execute(ctx, lease, claimed)
	completed, err := w.config.Store.LoadJob(message.JobID)
	if err != nil {
		return err
	}
	if completed.Phase != PhaseSucceeded && completed.Phase != PhaseFailed {
		return fmt.Errorf("SQS job did not reach durable completion")
	}
	return nil
}
