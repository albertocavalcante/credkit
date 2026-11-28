package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestCreateSecureAtFallsBackWithoutHardLinks(t *testing.T) {
	orig := linkFile
	linkFile = func(*os.Root, string, string) error { return &os.LinkError{Op: "link", Err: syscall.EPERM} }
	t.Cleanup(func() { linkFile = orig })

	root := t.TempDir()
	if err := CreateSecureAt(root, "k", []byte("first")); err != nil {
		t.Fatalf("CreateSecureAt() = %v", err)
	}
	if got, _ := ReadSecureAt(root, "k"); string(got) != "first" {
		t.Fatalf("value = %q", got)
	}
	if err := CreateSecureAt(root, "k", []byte("second")); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second CreateSecureAt() = %v, want ErrExist", err)
	}
	if got, _ := ReadSecureAt(root, "k"); string(got) != "first" {
		t.Fatalf("value replaced: %q", got)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 1 {
		t.Fatalf("files = %v, want only the credential", entries)
	}
}

func TestRemoveSecureAtSweepsHardLinkedStagingLeftover(t *testing.T) {
	root := t.TempDir()
	if err := CreateSecureAt(root, "k", []byte("data")); err != nil {
		t.Fatal(err)
	}
	// A crash between link and cleanup leaves a second link to the data.
	leftover := filepath.Join(root, stagingPrefix+"crashed")
	if err := os.Link(filepath.Join(root, "k"), leftover); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	unrelated := filepath.Join(root, stagingPrefix+"inflight")
	if err := os.WriteFile(unrelated, []byte("other"), FilePerm); err != nil {
		t.Fatal(err)
	}
	if err := RemoveSecureAt(root, "k"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(leftover); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("hard-linked leftover survived: %v", err)
	}
	if _, err := os.Lstat(unrelated); err != nil {
		t.Fatalf("fresh unrelated staging file was removed: %v", err)
	}
}

func TestCreateSecureAtSweepsStaleStaging(t *testing.T) {
	root := t.TempDir()
	stale := filepath.Join(root, stagingPrefix+"stale")
	fresh := filepath.Join(root, stagingPrefix+"fresh")
	for _, p := range []string{stale, fresh} {
		if err := os.WriteFile(p, []byte("x"), FilePerm); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * staleStagingAge)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	if err := CreateSecureAt(root, "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(stale); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stale staging file survived: %v", err)
	}
	if _, err := os.Lstat(fresh); err != nil {
		t.Fatalf("fresh staging file removed: %v", err)
	}
}
