package cluster

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/source"
)

func TestIdempotentJobCreationAndConflict(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	content := "snapshot"
	sum := sha256.Sum256([]byte(content))
	digest := hex.EncodeToString(sum[:])
	sub := Submission{WorkflowDigest: "sha256:" + strings.Repeat("a", 64), Source: Source{Kind: "archive"}}
	key := "retry-key-123"
	first, err := store.CreateJobIdempotent("tenant-a", key, sub, strings.NewReader(content), digest, false)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := store.CreateJobIdempotent("tenant-a", key, sub, strings.NewReader(content), digest, false)
	if err != nil || replay.ID != first.ID {
		t.Fatalf("replay=%+v err=%v, want %s", replay, err, first.ID)
	}
	changed := sub
	changed.Limits.CPUMillis = 2000
	if _, err := store.CreateJobIdempotent("tenant-a", key, changed, strings.NewReader(content), digest, false); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("changed limits: %v", err)
	}
	if _, err := store.CreateJobIdempotent("tenant-a", key, sub, strings.NewReader("changed"), strings.Repeat("f", 64), false); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("changed bytes: %v", err)
	}
	other, err := store.CreateJobIdempotent("tenant-b", key, sub, strings.NewReader(content), digest, false)
	if err != nil || other.ID == first.ID {
		t.Fatalf("cross-tenant job=%+v err=%v", other, err)
	}
	if _, err := store.CreateJobIdempotent("tenant-a", "bad", sub, strings.NewReader(content), digest, false); err == nil {
		t.Fatal("short key accepted")
	}
	if entries, err := os.ReadDir(filepath.Join(store.Root(), "queue")); err != nil || len(entries) != 2 {
		t.Fatalf("queue entries=%d err=%v", len(entries), err)
	}
}

func TestConcurrentIdempotentJobCreationAcrossStores(t *testing.T) {
	root := t.TempDir()
	a, err := OpenStore(root)
	if err != nil {
		t.Fatal(err)
	}
	b, err := OpenStore(root)
	if err != nil {
		t.Fatal(err)
	}
	content := "snapshot"
	sum := sha256.Sum256([]byte(content))
	digest := hex.EncodeToString(sum[:])
	sub := Submission{WorkflowDigest: "sha256:" + strings.Repeat("a", 64), Source: Source{Kind: "archive"}}
	jobs := make([]Job, 2)
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i, store := range []*Store{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			jobs[i], errs[i] = store.CreateJobIdempotent("tenant", "concurrent-key", sub, strings.NewReader(content), digest, false)
		}()
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil || jobs[0].ID != jobs[1].ID {
		t.Fatalf("jobs=%+v errors=%+v", jobs, errs)
	}
	entries, err := os.ReadDir(filepath.Join(root, "queue"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("queue entries=%d err=%v", len(entries), err)
	}
}

func TestIdempotentRetryRepairsMissingQueueAndPruneRemovesKey(t *testing.T) {
	root := t.TempDir()
	store, err := OpenStore(root)
	if err != nil {
		t.Fatal(err)
	}
	content := "snapshot"
	sum := sha256.Sum256([]byte(content))
	digest := hex.EncodeToString(sum[:])
	sub := Submission{WorkflowDigest: "sha256:" + strings.Repeat("a", 64), Source: Source{Kind: "archive"}}
	job, err := store.CreateJobIdempotent("tenant", "recover-key", sub, strings.NewReader(content), digest, false)
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(root, "queue", job.ID)
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("queue not reconciled: %v", err)
	}
	finished := time.Now().Add(-2 * time.Hour)
	job.Phase = PhaseSucceeded
	job.FinishedAt = &finished
	if err := store.SaveJob(job); err != nil {
		t.Fatal(err)
	}
	if err := store.Prune(time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "keys", store.keyPath("tenant", "recover-key")+".json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("key record remains: %v", err)
	}
}

func TestIdempotentRetryRepairsIncompleteJob(t *testing.T) {
	root := t.TempDir()
	store, err := OpenStore(root)
	if err != nil {
		t.Fatal(err)
	}
	content := "snapshot"
	sum := sha256.Sum256([]byte(content))
	digest := hex.EncodeToString(sum[:])
	sub := Submission{WorkflowDigest: "sha256:" + strings.Repeat("a", 64), Source: Source{Kind: "archive"}}
	job, err := store.CreateJobIdempotent("tenant", "repair-job-key", sub, strings.NewReader(content), digest, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(store.JobDir(job.ID)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "queue", job.ID)); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenStore(root)
	if err != nil {
		t.Fatal(err)
	}
	repaired, err := reopened.CreateJobIdempotent("tenant", "repair-job-key", sub, strings.NewReader(content), digest, false)
	if err != nil || repaired.ID != job.ID {
		t.Fatalf("repair=%+v err=%v", repaired, err)
	}
	if _, err := os.Stat(filepath.Join(root, "queue", job.ID)); err != nil {
		t.Fatalf("queue marker missing after repair: %v", err)
	}
}

func TestArchiveDirectoryIgnoresFileTimestamps(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "main.go")
	if err := os.WriteFile(path, []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(t.TempDir(), "first.zip")
	second := filepath.Join(t.TempDir(), "second.zip")
	limits := source.Limits{MaxFiles: 10, MaxExpandedBytes: 1 << 20}
	if err := ArchiveDirectory(root, first, limits, 1<<20); err != nil {
		t.Fatal(err)
	}
	changed := time.Now().Add(-24 * time.Hour)
	if err := os.Chtimes(path, changed, changed); err != nil {
		t.Fatal(err)
	}
	if err := ArchiveDirectory(root, second, limits, 1<<20); err != nil {
		t.Fatal(err)
	}
	a, err := SnapshotDigest(first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := SnapshotDigest(second)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatalf("same content produced different archives: %s != %s", a, b)
	}
}
