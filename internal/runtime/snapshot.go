package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
)

const maxSnapshotFiles = 100000
const maxSnapshotBytes = 1 << 30

// targetSnapshot hashes names, types, permissions, symlink targets and regular
// file bytes without following symlinks inside the target.
func targetSnapshot(root string) (string, error) {
	h := sha256.New()
	files := 0
	var bytes int64
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		files++
		if files > maxSnapshotFiles {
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
		writeSnapshotPart(h, filepath.ToSlash(rel), info.Mode().String())
		if entry.Type()&os.ModeSymlink != 0 {
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			writeSnapshotPart(h, link)
			return nil
		}
		if !entry.Type().IsRegular() {
			if entry.IsDir() {
				return nil
			}
			return fmt.Errorf("target snapshot contains unsupported file type at %s", rel)
		}
		bytes += info.Size()
		if bytes > maxSnapshotBytes {
			return fmt.Errorf("target snapshot exceeds byte limit")
		}
		writeSnapshotPart(h, fmt.Sprintf("%d", info.Size()))
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		n, copyErr := io.Copy(h, io.LimitReader(file, info.Size()+1))
		closeErr := file.Close()
		if copyErr != nil {
			return copyErr
		}
		if n != info.Size() {
			return fmt.Errorf("target changed during snapshot at %s", rel)
		}
		return closeErr
	})
	if err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func writeSnapshotPart(h hash.Hash, parts ...string) {
	for _, part := range parts {
		_, _ = io.WriteString(h, fmt.Sprintf("%d:", len(part)))
		_, _ = io.WriteString(h, part)
	}
}
