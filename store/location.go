package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ErrUnsafeLocation reports a directory where credentials would be easy to
// leak: inside a git work tree (one careless `git add` from publication) or
// inside a folder that a cloud service synchronizes to other machines.
var ErrUnsafeLocation = errors.New("unsafe credential location")

// CheckSafeLocation refuses dir when it lies inside a git work tree or a
// well-known cloud-synced folder (iCloud Drive and Mobile Documents, Dropbox,
// OneDrive, Google Drive, macOS Library/CloudStorage). The directory need not
// exist; its deepest existing ancestor is resolved through symlinks first.
//
// A home directory that is itself a git work tree (a dotfiles repository) does
// not count: only a work tree rooted below the home directory refuses. Outside
// the home directory every enclosing work tree counts.
//
// The check is a heuristic guard against accidents, not a security boundary:
// unrecognized sync tools and renamed folders pass. Callers that knowingly want
// such a location should skip the check. The returned error wraps
// ErrUnsafeLocation and names the reason, never file contents.
func CheckSafeLocation(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("resolve location: %w", err)
	}
	resolved := resolveExisting(abs)
	for _, candidate := range []string{abs, resolved} {
		if reason := cloudSyncedReason(candidate); reason != "" {
			return fmt.Errorf("%w: %s", ErrUnsafeLocation, reason)
		}
	}
	home := resolvedHome()
	for p := resolved; ; p = filepath.Dir(p) {
		if home != "" && p == home {
			break
		}
		if _, err := os.Lstat(filepath.Join(p, ".git")); err == nil {
			return fmt.Errorf("%w: inside a git work tree", ErrUnsafeLocation)
		}
		if parent := filepath.Dir(p); parent == p {
			break
		}
	}
	return nil
}

func resolvedHome() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	abs, err := filepath.Abs(home)
	if err != nil {
		return ""
	}
	return resolveExisting(abs)
}

// resolveExisting resolves symlinks in the deepest existing ancestor of path
// and re-appends the missing tail.
func resolveExisting(path string) string {
	var tail []string
	for p := path; ; p = filepath.Dir(p) {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				r = filepath.Join(r, tail[i])
			}
			return r
		}
		tail = append(tail, filepath.Base(p))
		if parent := filepath.Dir(p); parent == p {
			return path
		}
	}
}

func cloudSyncedReason(path string) string {
	parts := strings.Split(filepath.ToSlash(path), "/")
	for i, part := range parts {
		name := strings.ToLower(part)
		switch {
		case name == "mobile documents", name == "icloud drive", name == "iclouddrive":
			return "inside an iCloud-synced folder"
		case name == "dropbox" || strings.HasPrefix(name, "dropbox ") || strings.HasPrefix(name, "dropbox-"):
			return "inside a Dropbox folder"
		case name == "onedrive" || strings.HasPrefix(name, "onedrive ") || strings.HasPrefix(name, "onedrive-"):
			return "inside a OneDrive folder"
		case name == "google drive" || name == "googledrive" || strings.HasPrefix(name, "googledrive-"):
			return "inside a Google Drive folder"
		case name == "cloudstorage" && i > 0 && strings.EqualFold(parts[i-1], "Library"):
			return "inside macOS Library/CloudStorage"
		}
	}
	return ""
}
