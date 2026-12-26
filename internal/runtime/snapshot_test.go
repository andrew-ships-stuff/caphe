package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func BenchmarkTargetSnapshot(b *testing.B) {
	dir := b.TempDir()
	block := make([]byte, 1<<20)
	for i := range block {
		block[i] = byte(i)
	}
	for i := 0; i < 32; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("file-%03d", i)), block, 0o600); err != nil {
			b.Fatal(err)
		}
	}
	for _, workers := range []int{1, 4, 8} {
		b.Run(fmt.Sprintf("workers-%d", workers), func(b *testing.B) {
			previous := runtime.GOMAXPROCS(workers)
			defer runtime.GOMAXPROCS(previous)
			b.SetBytes(32 << 20)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := targetSnapshot(dir); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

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
	previous := runtime.GOMAXPROCS(1)
	serial, serialErr := targetSnapshot(dir)
	runtime.GOMAXPROCS(previous)
	if serialErr != nil || serial != first {
		t.Fatalf("parallel snapshot differs from serial: %q %q %v", first, serial, serialErr)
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
