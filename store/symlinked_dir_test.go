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
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != store.DirPerm {
			t.Errorf("target mode = %v", info.Mode().Perm())
		}
	}

	// The absolute-path helpers trust the file's immediate parent, link or not.
	elsewhere := t.TempDir()
	nested := filepath.Join(app, "tokens")
	symlinkOrSkip(t, elsewhere, nested)
	if runtime.GOOS != "windows" {
		if err := store.WriteSecure(filepath.Join(nested, "work"), []byte("invented")); err != nil {
			t.Errorf("WriteSecure: %v", err)
		}
		if _, err := os.Stat(filepath.Join(elsewhere, "work")); err != nil {
			t.Errorf("file not in the link target: %v", err)
		}
	}

	symlinkOrSkip(t, filepath.Join(target, "tokens.json"), filepath.Join(app, "linked.json"))
	if err := store.EnsureDir(filepath.Join(app, "linked.json")); err == nil {
		t.Error("EnsureDir accepted a link to a file")
	}
}
