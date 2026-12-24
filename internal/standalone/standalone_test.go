package standalone

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteVerifiedRepairsTamperedCache(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not preserve Unix executable permission bits")
	}
	path := filepath.Join(t.TempDir(), "cache", "scanner")
	good := []byte("pinned executable")
	hash := sha256.Sum256(good)
	digest := hex.EncodeToString(hash[:])
	if err := writeVerified(path, bytes.NewReader(good), digest, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("tampered"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeVerified(path, bytes.NewReader(good), digest, 0o700); err != nil {
		t.Fatal(err)
	}
	if !verifyFile(path, digest) {
		t.Fatal("tampered executable was not repaired")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeVerified(path, bytes.NewReader(good), digest, 0o700); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatal("cached executable permissions were not repaired")
	}
	if err := os.WriteFile(path, []byte("tampered again"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeVerified(path, bytes.NewReader([]byte("wrong")), digest, 0o700); err == nil {
		t.Fatal("unverified bytes were accepted")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "tampered again" {
		t.Fatal("a failed write replaced the existing executable")
	}
}
