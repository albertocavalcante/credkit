package audit_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/albertocavalcante/credkit/audit"
)

// The lock is best effort: an entry is recorded even when it cannot be taken.
func TestLogSucceedsWhenTheLockFileIsUnusable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path+".lock"); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks unavailable: %v", err)
		}
		t.Fatal(err)
	}
	if err := audit.NewLogger(path).Log(audit.Entry{Action: "login"}); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(target); err != nil || len(data) != 0 {
		t.Fatalf("followed the lock symlink: %q, %v", data, err)
	}
}

// Without the lock, an entry after a cut-off line still gets its own line.
func TestEntryAfterACutOffLineIsKeptWithoutTheLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte(`{"action":"cut`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path+".lock", 0o700); err != nil {
		t.Fatal(err)
	}
	logger := audit.NewLogger(path)
	if err := logger.Log(audit.Entry{Action: "login"}); err != nil {
		t.Fatal(err)
	}
	entries, err := logger.Query(time.Time{}, "")
	if err != nil || len(entries) != 1 || entries[0].Action != "login" {
		t.Fatalf("entries = %+v, %v", entries, err)
	}
}
