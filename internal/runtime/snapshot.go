package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

const maxSnapshotFiles = 100000
const maxSnapshotBytes = 1 << 30

type snapshotEntry struct {
	path, rel, mode, link string
	size                  int64
	regular               bool
	digest                [sha256.Size]byte
}

// targetSnapshot hashes target metadata and file bytes without following
// symlinks. File hashes run concurrently, then join in sorted path order.
func targetSnapshot(root string) (string, error) {
	entries := make([]snapshotEntry, 0, 128)
	var bytes int64
	regularCount := 0
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if len(entries) >= maxSnapshotFiles {
			return fmt.Errorf("target snapshot exceeds file limit")
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		item := snapshotEntry{path: path, rel: filepath.ToSlash(rel), mode: info.Mode().String()}
		if entry.Type()&os.ModeSymlink != 0 {
			item.link, err = os.Readlink(path)
			if err != nil {
				return err
			}
		} else if entry.Type().IsRegular() {
			item.regular = true
			regularCount++
			item.size = info.Size()
			bytes += item.size
			if bytes > maxSnapshotBytes {
				return fmt.Errorf("target snapshot exceeds byte limit")
			}
		} else if !entry.IsDir() {
			return fmt.Errorf("target snapshot contains unsupported file type at %s", rel)
		}
		entries = append(entries, item)
		return nil
	})
	if err != nil {
		return "", err
	}
	if regularCount <= 1 {
		for i := range entries {
			if !entries[i].regular {
				continue
			}
			digest, err := hashSnapshotFile(entries[i])
			if err != nil {
				return "", err
			}
			entries[i].digest = digest
		}
		return joinedSnapshotDigest(entries), nil
	}
	workers := runtime.GOMAXPROCS(0)
	if workers > 8 {
		workers = 8
	}
	if workers > regularCount {
		workers = regularCount
	}
	if workers < 1 {
		workers = 1
	}
	jobs := make(chan int)
	errors := make(chan error, 1)
	var group sync.WaitGroup
	for i := 0; i < workers; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := range jobs {
				digest, err := hashSnapshotFile(entries[index])
				if err != nil {
					select {
					case errors <- err:
					default:
					}
					continue
				}
				entries[index].digest = digest
			}
		}()
	}
	for i := range entries {
		if entries[i].regular {
			jobs <- i
		}
	}
	close(jobs)
	group.Wait()
	select {
	case err := <-errors:
		return "", err
	default:
	}
	return joinedSnapshotDigest(entries), nil
}

func joinedSnapshotDigest(entries []snapshotEntry) string {
	h := sha256.New()
	_, _ = io.WriteString(h, "caphe-target-snapshot-v2\x00")
	for _, item := range entries {
		writeSnapshotPart(h, item.rel, item.mode)
		if item.regular {
			writeSnapshotPart(h, fmt.Sprintf("%d", item.size))
			_, _ = h.Write(item.digest[:])
		} else if item.link != "" {
			writeSnapshotPart(h, item.link)
		}
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func hashSnapshotFile(item snapshotEntry) ([sha256.Size]byte, error) {
	file, err := os.Open(item.path)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	h := sha256.New()
	n, copyErr := io.Copy(h, io.LimitReader(file, item.size+1))
	closeErr := file.Close()
	if copyErr != nil {
		return [sha256.Size]byte{}, copyErr
	}
	if closeErr != nil {
		return [sha256.Size]byte{}, closeErr
	}
	if n != item.size {
		return [sha256.Size]byte{}, fmt.Errorf("target changed during snapshot at %s", item.rel)
	}
	var digest [sha256.Size]byte
	copy(digest[:], h.Sum(nil))
	return digest, nil
}

func writeSnapshotPart(h hash.Hash, parts ...string) {
	for _, part := range parts {
		_, _ = io.WriteString(h, fmt.Sprintf("%d:", len(part)))
		_, _ = io.WriteString(h, part)
	}
}
