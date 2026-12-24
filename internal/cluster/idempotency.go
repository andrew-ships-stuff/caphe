package cluster

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

var ErrIdempotencyConflict = errors.New("idempotency key was used for a different submission")
var ErrIdempotencyBusy = errors.New("idempotency key is being processed; retry later")

var idempotencyKeyPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{7,127}$`)

func ValidIdempotencyKey(key string) bool { return idempotencyKeyPattern.MatchString(key) }

func NewIdempotencyKey() (string, error) { return newID("req-") }

type keyRecord struct {
	JobID              string    `json:"jobId"`
	RequestFingerprint string    `json:"requestFingerprint"`
	Fingerprint        string    `json:"fingerprint"`
	CreatedAt          time.Time `json:"createdAt"`
}

func submissionFingerprint(sub Submission, snapshotDigest string) (string, error) {
	data, err := json.Marshal(struct {
		Version        int        `json:"version"`
		Submission     Submission `json:"submission"`
		SnapshotDigest string     `json:"snapshotDigest"`
	}{1, sub, snapshotDigest})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func requestFingerprint(sub Submission) (string, error) {
	return submissionFingerprint(sub, "")
}

func SnapshotDigest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *Store) keyPath(tenant, key string) string {
	sum := sha256.Sum256([]byte(tenant + "\x00" + key))
	return hex.EncodeToString(sum[:])
}

func (s *Store) lockKey(hash string) (func(), error) {
	lock := filepath.Join(s.root, "key-locks", hash)
	for attempt := 0; ; attempt++ {
		err := os.Mkdir(lock, 0o700)
		if err == nil {
			return func() { _ = os.Remove(lock) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if attempt == 100 {
			return nil, ErrIdempotencyBusy
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// CreateJobIdempotent binds a tenant key to a validated submission and source
// snapshot. A durable record is written before the job so a retry can repair a
// crash between snapshot, job, and queue writes.
func (s *Store) CreateJobIdempotent(tenant, key string, sub Submission, archive io.Reader, snapshotDigest string, networkEnforced bool) (Job, error) {
	if !validTenant(tenant) || !ValidIdempotencyKey(key) || !digestPattern.MatchString("sha256:"+snapshotDigest) {
		return Job{}, fmt.Errorf("invalid idempotent submission")
	}
	fingerprint, err := submissionFingerprint(sub, snapshotDigest)
	if err != nil {
		return Job{}, err
	}
	requestHash, err := requestFingerprint(sub)
	if err != nil {
		return Job{}, err
	}
	hash := s.keyPath(tenant, key)
	unlock, err := s.lockKey(hash)
	if err != nil {
		return Job{}, err
	}
	defer unlock()
	path := filepath.Join(s.root, "keys", hash+".json")
	var record keyRecord
	if err := readJSON(path, &record); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return Job{}, err
		}
		id, err := newID("job-")
		if err != nil {
			return Job{}, err
		}
		record = keyRecord{JobID: id, RequestFingerprint: requestHash, Fingerprint: fingerprint, CreatedAt: time.Now().UTC()}
		if err := writeJSONAtomic(path, record); err != nil {
			return Job{}, err
		}
	} else if record.Fingerprint != fingerprint {
		return Job{}, ErrIdempotencyConflict
	}
	if !validJobID(record.JobID) {
		return Job{}, fmt.Errorf("invalid idempotency record")
	}
	job, err := s.LoadJob(record.JobID)
	if err == nil {
		if job.Tenant != tenant {
			return Job{}, fmt.Errorf("invalid idempotency record")
		}
		if err := s.ensureQueued(job); err != nil {
			return Job{}, err
		}
		return job, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return Job{}, err
	}
	// An incomplete job directory can only belong to this reservation's job ID.
	if err := os.RemoveAll(s.JobDir(record.JobID)); err != nil {
		return Job{}, err
	}
	return s.createJobWithID(record.JobID, tenant, sub, archive, snapshotDigest, networkEnforced)
}

// LookupGitJob permits a replay of an immutable commit without fetching it
// again. ZIP submissions still require the uploaded bytes for comparison.
func (s *Store) LookupGitJob(tenant, key string, sub Submission) (Job, error) {
	if !validTenant(tenant) || !ValidIdempotencyKey(key) || sub.Source.Kind != "git" {
		return Job{}, fmt.Errorf("invalid idempotent lookup")
	}
	unlock, err := s.lockKey(s.keyPath(tenant, key))
	if err != nil {
		return Job{}, err
	}
	defer unlock()
	var record keyRecord
	if err := readJSON(filepath.Join(s.root, "keys", s.keyPath(tenant, key)+".json"), &record); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Job{}, ErrNotFound
		}
		return Job{}, err
	}
	hash, err := requestFingerprint(sub)
	if err != nil {
		return Job{}, err
	}
	if record.RequestFingerprint != hash {
		return Job{}, ErrIdempotencyConflict
	}
	job, err := s.LoadJob(record.JobID)
	if errors.Is(err, ErrNotFound) {
		return Job{}, ErrNotFound
	}
	if err != nil {
		return Job{}, err
	}
	if job.Tenant != tenant {
		return Job{}, fmt.Errorf("invalid idempotency record")
	}
	return job, s.ensureQueued(job)
}

func (s *Store) ensureQueued(job Job) error {
	if job.Phase != PhaseQueued {
		return nil
	}
	if job.Submission.Source.Kind == "archive" || job.Submission.Source.Kind == "git" {
		if _, err := os.Stat(filepath.Join(s.JobDir(job.ID), "source.zip")); err != nil {
			return fmt.Errorf("queued job source snapshot unavailable: %w", err)
		}
	}
	if _, err := os.Stat(filepath.Join(s.root, "running", job.ID)); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := os.OpenFile(filepath.Join(s.root, "queue", job.ID), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return file.Close()
}

// ReconcileQueue restores a marker when a process stopped after persisting a
// queued job but before enqueueing it. Incomplete job directories without a
// job record remain invisible and are repaired by a keyed retry.
func (s *Store) ReconcileQueue() error {
	keyHashes := map[string]string{}
	keys, err := os.ReadDir(filepath.Join(s.root, "keys"))
	if err != nil {
		return err
	}
	for _, entry := range keys {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		var record keyRecord
		if err := readJSON(filepath.Join(s.root, "keys", entry.Name()), &record); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		keyHashes[record.JobID] = entry.Name()[:len(entry.Name())-len(".json")]
	}
	entries, err := os.ReadDir(filepath.Join(s.root, "jobs"))
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() || !validJobID(entry.Name()) {
			continue
		}
		job, err := s.LoadJob(entry.Name())
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if hash, ok := keyHashes[job.ID]; ok {
			unlock, err := s.lockKey(hash)
			if errors.Is(err, ErrIdempotencyBusy) {
				continue
			}
			if err != nil {
				return err
			}
			err = s.ensureQueued(job)
			unlock()
			if err != nil {
				return err
			}
			continue
		}
		if time.Since(job.CreatedAt) < 30*time.Second {
			continue
		}
		if err := s.ensureQueued(job); err != nil {
			return err
		}
	}
	return nil
}
