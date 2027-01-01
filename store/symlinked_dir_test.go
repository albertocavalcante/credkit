package store_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/albertocavalcante/credkit/audit"
	"github.com/albertocavalcante/credkit/store"
	"github.com/albertocavalcante/credkit/token"
)

// An app directory linked into a dotfiles folder is the caller's trusted root.
func TestSymlinkedAppDirectory(t *testing.T) {
	target := filepath.Join(t.TempDir(), "dotfiles")
	if err := store.EnsureDir(target); err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(t.TempDir(), "app")
	symlinkOrSkip(t, target, app)
	if runtime.GOOS != "windows" {
		if err := os.Chmod(target, 0o750); err != nil {
			t.Fatal(err)
		}
	}

	if err := store.EnsureDir(app); err != nil {
		t.Fatalf("EnsureDir: %v", err)
	}
	if err := token.NewLedger(filepath.Join(app, "tokens.json")).Record(&token.Metadata{Provider: "p", ID: "id"}); err != nil {
		t.Errorf("ledger: %v", err)
	}
	if err := audit.NewLogger(filepath.Join(app, "audit.log")).Log(audit.Entry{Action: "login"}); err != nil {
		t.Errorf("audit: %v", err)
	}
	lock, err := store.OpenLockSecure(filepath.Join(app, "session.lock"))
	if err != nil {
		t.Errorf("lock: %v", err)
	} else {
		_ = lock.Close()
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(target)
		if err != nil || info.Mode().Perm() != store.DirPerm {
			t.Errorf("target mode = %v, %v", info.Mode().Perm(), err)
		}
	}

	file := filepath.Join(app, "file")
	if err := store.EnsureDir(file); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, filepath.Join(target, "tokens.json"), filepath.Join(app, "linked.json"))
	if err := store.EnsureDir(filepath.Join(app, "linked.json")); err == nil {
		t.Error("EnsureDir accepted a link to a file")
	}
}
