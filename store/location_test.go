package store_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/albertocavalcante/credkit/store"
)

func TestCheckSafeLocation(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	worktree := filepath.Join(root, "wt")
	if err := os.MkdirAll(worktree, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(worktree, ".git"), []byte("gitdir: x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(repo, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	cases := []struct {
		name   string
		dir    string
		unsafe bool
	}{
		{"plain directory", filepath.Join(root, "plain", "sessions"), false},
		{"git repository", filepath.Join(repo, "creds"), true},
		{"linked worktree file", filepath.Join(worktree, "creds"), true},
		{"symlink into repository", filepath.Join(link, "creds"), true},
		{"iCloud", filepath.Join(root, "Library", "Mobile Documents", "com~apple~CloudDocs", "x"), true},
		{"Dropbox", filepath.Join(root, "Dropbox", "x"), true},
		{"OneDrive business", filepath.Join(root, "OneDrive - Example", "x"), true},
		{"Google Drive", filepath.Join(root, "Google Drive", "x"), true},
		{"CloudStorage", filepath.Join(root, "Library", "CloudStorage", "GoogleDrive-a@example.com"), true},
		{"similar name", filepath.Join(root, "dropboxes", "x"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := store.CheckSafeLocation(tc.dir)
			if tc.unsafe && !errors.Is(err, store.ErrUnsafeLocation) {
				t.Fatalf("CheckSafeLocation() = %v, want ErrUnsafeLocation", err)
			}
			if !tc.unsafe && err != nil {
				t.Fatalf("CheckSafeLocation() = %v, want nil", err)
			}
		})
	}
}

func TestCheckSafeLocationWithARelativeHome(t *testing.T) {
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(repo)
	t.Setenv("HOME", ".")
	t.Setenv("USERPROFILE", ".")
	if err := store.CheckSafeLocation(filepath.Join(repo, "creds")); !errors.Is(err, store.ErrUnsafeLocation) {
		t.Errorf("CheckSafeLocation() = %v, want ErrUnsafeLocation", err)
	}
}
