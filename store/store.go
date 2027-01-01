// Package store provides secure file I/O with XDG Base Directory compliance.
//
// POSIX storage uses owner-only permission bits. Windows uses handle-based ACL
// validation: owners and every access-granting principal must be the effective
// calling user, LocalSystem or BUILTIN\Administrators. Applications must provision
// private Windows ACLs, including child inheritance, before storing credentials;
// this package does not repair ACLs. Reads never change permission metadata.
package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	// DirPerm is the POSIX permission mode for directories containing sensitive data.
	DirPerm = 0o700
	// FilePerm is the POSIX permission mode for files containing sensitive data.
	FilePerm = 0o600
)

// ErrUnsafePath identifies unsafe sensitive-data paths or permissions, including
// managed symlinks, unexpected file types, and permissions outside the storage policy.
var ErrUnsafePath = errors.New("unsafe sensitive-data path")

// XDGConfigDir returns the XDG-compliant config directory for the given app.
// It respects an absolute $XDG_CONFIG_HOME and falls back to
// ~/.config/<appName>. A relative value is ignored, as the XDG spec requires. The
// fallback fails if the home directory is not an absolute path.
func XDGConfigDir(appName string) (string, error) {
	configHome := os.Getenv("XDG_CONFIG_HOME")
	if !filepath.IsAbs(configHome) {
		home, err := absoluteHome()
		if err != nil {
			return "", err
		}
		configHome = filepath.Join(home, ".config")
	}
	return filepath.Join(configHome, appName), nil
}

// XDGStateDir returns the XDG state directory for the given app: an absolute
// $XDG_STATE_HOME or ~/.local/state, plus the app name. Session caches and locks are
// regenerable state, so prefer it over the config directory. The fallback fails
// if the home directory is not an absolute path.
func XDGStateDir(appName string) (string, error) {
	stateHome := os.Getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(stateHome) {
		home, err := absoluteHome()
		if err != nil {
			return "", err
		}
		stateHome = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(stateHome, appName), nil
}

// absoluteHome is os.UserHomeDir, refusing a relative value: it would put
// credentials under whatever directory the command runs in.
func absoluteHome() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	if !filepath.IsAbs(home) {
		return "", errors.New("resolve home directory: HOME (USERPROFILE on Windows) is not an absolute path")
	}
	return home, nil
}

// EnsureDir creates a directory when needed and checks its security boundary.
// path is the caller's trusted root, so it may be a symlink to a directory; the
// directory it leads to is the one checked.
// POSIX modes are repaired to DirPerm. Windows requires a pre-provisioned private
// ACL and never changes it; inherited ACLs on newly created directories are checked.
func EnsureDir(path string) error {
	if err := os.MkdirAll(path, DirPerm); err != nil {
		return fmt.Errorf("create directory %s: %w", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("inspect directory %s: %w", path, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("secure directory %s: %w", path, ErrUnsafePath)
	}
	if err := secureDirectoryPath(path, info); err != nil {
		return fmt.Errorf("secure directory %s: %w", path, err)
	}
	return nil
}

// WriteSecure replaces path with a staged file, creating parent directories
// as needed. POSIX storage uses FilePerm/DirPerm; Windows ACLs must already be
// private. Replacement atomicity depends on the operating system and filesystem,
// even within one directory. The parent is caller-trusted; use WriteSecureAt
// when a configured application root must constrain descendant traversal.
func WriteSecure(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := EnsureDir(dir); err != nil {
		return err
	}
	return WriteSecureAt(dir, filepath.Base(path), data)
}

// ReadSecure reads data from path. Returns an error wrapping [os.ErrNotExist]
// if the file does not exist.
func ReadSecure(path string) ([]byte, error) {
	return ReadSecureAt(filepath.Dir(path), filepath.Base(path))
}

// Exists reports whether path exists on disk.
func Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
