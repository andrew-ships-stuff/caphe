package runtime

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestTargetSnapshotTracksContentAndSymlink(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(file, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := targetSnapshot(dir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := targetSnapshot(dir)
	if err != nil || second != first {
		t.Fatalf("unstable snapshot: %q %q %v", first, second, err)
	}
	if err := os.WriteFile(file, []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err := targetSnapshot(dir)
	if err != nil || changed == first {
		t.Fatalf("content change not observed: %q %v", changed, err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Symlink("a.txt", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	linked, err := targetSnapshot(dir)
	if err != nil || linked == changed {
		t.Fatalf("symlink not observed: %q %v", linked, err)
	}
}
