package store_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/albertocavalcante/credkit/store"
)

func TestOpenLockSecureIsReadWritePrivateAndSymlinkSafe(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "locks")
	path := filepath.Join(dir, "a.lock")
	f, err := store.OpenLockSecure(path)
	if err != nil {
		t.Fatal(err)
	}
	// Windows LockFileEx needs write-data access, so the handle must be writable.
	if _, err := f.WriteString("x"); err != nil {
		t.Fatalf("lock handle is not writable: %v", err)
	}
	_ = f.Close()
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(path); info.Mode().Perm() != store.FilePerm {
			t.Fatalf("mode = %v", info.Mode().Perm())
		}
	}
	again, err := store.OpenLockSecure(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	_ = again.Close()

	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.lock")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := store.OpenLockSecure(link); err == nil {
		t.Fatal("OpenLockSecure followed a symlink")
	}
}

func TestCreateSecureAtIsCreateOnly(t *testing.T) {
	root := t.TempDir()
	if err := store.CreateSecureAt(root, "k", []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSecureAt(root, "k", []byte("second")); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second CreateSecureAt() = %v, want ErrExist", err)
	}
	if got, _ := store.ReadSecureAt(root, "k"); string(got) != "first" {
		t.Fatalf("value replaced: %q", got)
	}
	entries, _ := os.ReadDir(root)
	if len(entries) != 1 {
		t.Fatalf("staging files left behind: %v", entries)
	}
}

func TestXDGStateDir(t *testing.T) {
	// "/state" has no drive letter, so it is not absolute on Windows.
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	if got, _ := store.XDGStateDir("mycli"); got != filepath.Join(state, "mycli") {
		t.Fatalf("XDGStateDir() = %q", got)
	}
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("HOME", "/home/example")
	t.Setenv("USERPROFILE", "/home/example")
	if got, _ := store.XDGStateDir("mycli"); got != filepath.Join("/home/example", ".local", "state", "mycli") {
		t.Fatalf("XDGStateDir() = %q", got)
	}
}

func TestCheckSafeLocationTreatsHomeWorkTreeAsSafe(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if err := os.Mkdir(filepath.Join(home, ".git"), 0o700); err != nil { // dotfiles repository
		t.Fatal(err)
	}
	nested := filepath.Join(home, "project")
	if err := os.MkdirAll(filepath.Join(nested, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := store.CheckSafeLocation(filepath.Join(home, ".local", "state", "mycli")); err != nil {
		t.Fatalf("state dir under a dotfiles home refused: %v", err)
	}
	if err := store.CheckSafeLocation(filepath.Join(nested, "creds")); !errors.Is(err, store.ErrUnsafeLocation) {
		t.Fatalf("work tree below home = %v, want ErrUnsafeLocation", err)
	}
}
