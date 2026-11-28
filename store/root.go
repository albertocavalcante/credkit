package store

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// stagingPrefix names the private temporary files used while writing. A crash
// can leave one behind; staleStagingAge is how old one must be before it is
// swept as abandoned (a live write finishes in far less).
const (
	stagingPrefix   = ".credkit-write-"
	staleStagingAge = 10 * time.Minute
)

// linkFile is the hard-link step of CreateSecureAt, a seam so tests can
// simulate filesystems without hard links (exFAT, some SMB and FUSE mounts).
var linkFile = func(r *os.Root, oldname, newname string) error { return r.Link(oldname, newname) }

// sweepStaging removes abandoned staging files in r: those older than
// staleStagingAge and, when target is non-nil, any that are another hard link
// to target (a crash between link and cleanup leaves one, which would keep a
// deleted credential's bytes on disk). Failures are ignored: it is best effort.
func sweepStaging(r *os.Root, target os.FileInfo, now time.Time) {
	entries, err := fs.ReadDir(r.FS(), ".")
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, stagingPrefix) {
			continue
		}
		info, err := r.Lstat(name)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if now.Sub(info.ModTime()) > staleStagingAge || (target != nil && os.SameFile(info, target)) {
			_ = r.Remove(name)
		}
	}
}

// openDirectory treats rootDir as a caller-trusted boundary, including an
// intentional symlink there. Descendants must be real directories within it.
func openDirectory(rootDir, name string, create bool) (*os.Root, error) {
	if !filepath.IsLocal(name) {
		return nil, ErrUnsafePath
	}
	if create {
		if err := os.MkdirAll(rootDir, DirPerm); err != nil {
			return nil, fmt.Errorf("create storage root: %w", err)
		}
	}
	r, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, fmt.Errorf("open storage root: %w", err)
	}
	if err := secureDirectory(r, nil, create); err != nil {
		_ = r.Close()
		return nil, err
	}
	for _, part := range strings.Split(filepath.Clean(name), string(filepath.Separator)) {
		if part == "." {
			continue
		}
		info, err := r.Lstat(part)
		if errors.Is(err, fs.ErrNotExist) && create {
			if err = r.Mkdir(part, DirPerm); err == nil || errors.Is(err, fs.ErrExist) {
				info, err = r.Lstat(part)
			}
		}
		if err != nil {
			_ = r.Close()
			return nil, fmt.Errorf("inspect storage directory: %w", err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			_ = r.Close()
			return nil, ErrUnsafePath
		}
		next, err := r.OpenRoot(part)
		_ = r.Close()
		if err != nil {
			return nil, fmt.Errorf("open storage directory: %w", err)
		}
		r = next
		if err := secureDirectory(r, info, create); err != nil {
			_ = r.Close()
			return nil, err
		}
	}
	return r, nil
}

func secureDirectory(r *os.Root, expected os.FileInfo, create bool) error {
	f, err := r.Open(".")
	if err != nil {
		return fmt.Errorf("open directory handle: %w", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("inspect directory handle: %w", err)
	}
	if !info.IsDir() || (expected != nil && !os.SameFile(info, expected)) {
		return ErrUnsafePath
	}
	return securePermissions(f, info, DirPerm, create)
}

func openParent(rootDir, name string, create bool) (*os.Root, string, error) {
	if !filepath.IsLocal(name) {
		return nil, "", ErrUnsafePath
	}
	r, err := openDirectory(rootDir, filepath.Dir(name), create)
	return r, filepath.Base(name), err
}

func regularInfo(r *os.Root, name string) (os.FileInfo, error) {
	info, err := r.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrUnsafePath
	}
	return info, nil
}

// WriteSecureAt replaces a regular file beneath a trusted root using a staged
// file and rename. name must be relative; managed descendants cannot be symlinks.
// Replacement atomicity depends on the operating system and filesystem. Windows
// handles opened without delete sharing can prevent replacement; failure leaves
// the previous destination intact. Windows ACLs must already be private.
func WriteSecureAt(rootDir, name string, data []byte) error {
	r, base, err := openParent(rootDir, name, true)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	if _, err = regularInfo(r, base); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("inspect destination: %w", err)
	}
	temporary := stagingPrefix + rand.Text()
	f, err := r.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, FilePerm)
	if err != nil {
		return fmt.Errorf("create temporary credential file: %w", err)
	}
	defer func() { _ = r.Remove(temporary) }()
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("inspect temporary credential file: %w", err)
	}
	if err := securePermissions(f, info, FilePerm, true); err != nil {
		return fmt.Errorf("secure temporary credential file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write credential file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync credential file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close credential file: %w", err)
	}
	if err := r.Rename(temporary, base); err != nil {
		return fmt.Errorf("replace credential file: %w", err)
	}
	return nil
}

// openManagedFile verifies file identity before chmod or IO. Exclusive creation
// prevents a missing-file check from following a subsequently inserted symlink.
func openManagedFile(r *os.Root, name string, flags int, create bool) (*os.File, error) {
	for range 2 {
		info, err := regularInfo(r, name)
		openFlags := flags
		if errors.Is(err, fs.ErrNotExist) && create {
			openFlags |= os.O_CREATE | os.O_EXCL
		} else if err != nil {
			return nil, err
		}
		f, err := r.OpenFile(name, openFlags, FilePerm)
		if errors.Is(err, fs.ErrExist) && info == nil {
			continue
		}
		if err != nil {
			return nil, err
		}
		opened, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		if !opened.Mode().IsRegular() || (info != nil && !os.SameFile(info, opened)) {
			_ = f.Close()
			return nil, ErrUnsafePath
		}
		if err := securePermissions(f, opened, FilePerm, flags&(os.O_WRONLY|os.O_RDWR) != 0); err != nil {
			_ = f.Close()
			return nil, err
		}
		return f, nil
	}
	return nil, fmt.Errorf("secure file changed during creation: %w", ErrUnsafePath)
}

// ReadSecureAt reads a private regular file beneath the trusted root.
// Unsafe POSIX modes or Windows ACLs return ErrUnsafePath; reads never repair them.
func ReadSecureAt(rootDir, name string) ([]byte, error) {
	r, base, err := openParent(rootDir, name, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	f, err := openManagedFile(r, base, os.O_RDONLY, false)
	if err != nil {
		return nil, fmt.Errorf("open credential file: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("read credential file: %w", err)
	}
	return data, nil
}

// RemoveSecureAt removes a regular file beneath the trusted root.
// Parent directories must already be private; removal never repairs permissions.
func RemoveSecureAt(rootDir, name string) error {
	r, base, err := openParent(rootDir, name, false)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	info, err := regularInfo(r, base)
	if err != nil {
		return err
	}
	// Staging leftovers that are hard links to this file would outlive it.
	sweepStaging(r, info, time.Now())
	return r.Remove(base)
}

// ReadDirSecureAt lists a real managed directory in filename order.
// The root and managed directories must already be private. Permissions are unchanged.
func ReadDirSecureAt(rootDir, name string) ([]fs.DirEntry, error) {
	r, err := openDirectory(rootDir, name, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return fs.ReadDir(r.FS(), ".")
}

// ExistsSecureAt reports whether a readable private regular file exists beneath the root.
// Unsafe paths or permissions report false without changing filesystem modes.
func ExistsSecureAt(rootDir, name string) bool {
	r, base, err := openParent(rootDir, name, false)
	if err != nil {
		return false
	}
	defer func() { _ = r.Close() }()
	f, err := openManagedFile(r, base, os.O_RDONLY, false)
	if err != nil {
		return false
	}
	return f.Close() == nil
}

// OpenAppendSecure opens a private regular file for append. Its parent is
// caller-trusted; existing file symlinks and nonregular targets are rejected.
// The caller owns closing the returned file.
func OpenAppendSecure(path string) (*os.File, error) {
	dir := filepath.Dir(path)
	if err := EnsureDir(dir); err != nil {
		return nil, err
	}
	r, base, err := openParent(dir, filepath.Base(path), true)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	f, err := openManagedFile(r, base, os.O_APPEND|os.O_WRONLY, true)
	if err != nil {
		return nil, fmt.Errorf("open secure append file: %w", err)
	}
	return f, nil
}

// OpenLockSecure opens a private regular file for read and write, creating it
// when missing, for use as an advisory lock target. Unlike OpenAppendSecure the
// handle keeps write-data access, which Windows requires for LockFileEx. The
// parent directory is created private; existing symlinks and nonregular
// targets are rejected. The caller owns closing the returned file.
func OpenLockSecure(path string) (*os.File, error) {
	dir := filepath.Dir(path)
	if err := EnsureDir(dir); err != nil {
		return nil, err
	}
	r, base, err := openParent(dir, filepath.Base(path), true)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	f, err := openManagedFile(r, base, os.O_RDWR, true)
	if err != nil {
		return nil, fmt.Errorf("open secure lock file: %w", err)
	}
	return f, nil
}

// CreateSecureAt stores data under a name that must not exist yet. The content
// is staged privately and hard-linked into place, so readers never see a
// partial file and a concurrent creator loses cleanly: the error wraps
// [fs.ErrExist] and the existing file is untouched.
//
// Filesystems without hard links (exFAT, some SMB and FUSE mounts) make the
// link step fail. CreateSecureAt then creates the file directly with
// O_EXCL: still create-only, but weaker, because a reader can observe a
// partially written file and a crash can leave a truncated one behind.
// Abandoned staging files older than ten minutes are removed on each call.
func CreateSecureAt(rootDir, name string, data []byte) error {
	r, base, err := openParent(rootDir, name, true)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	if _, err = regularInfo(r, base); err == nil {
		return fmt.Errorf("create credential file: %w", fs.ErrExist)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("inspect destination: %w", err)
	}
	sweepStaging(r, nil, time.Now())
	temporary := stagingPrefix + rand.Text()
	f, err := r.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, FilePerm)
	if err != nil {
		return fmt.Errorf("create temporary credential file: %w", err)
	}
	defer func() { _ = r.Remove(temporary) }()
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("inspect temporary credential file: %w", err)
	}
	if err = securePermissions(f, info, FilePerm, true); err != nil {
		return fmt.Errorf("secure temporary credential file: %w", err)
	}
	if _, err = f.Write(data); err != nil {
		return fmt.Errorf("write credential file: %w", err)
	}
	if err = f.Sync(); err != nil {
		return fmt.Errorf("sync credential file: %w", err)
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("close credential file: %w", err)
	}
	err = linkFile(r, temporary, base)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, fs.ErrExist):
		return fmt.Errorf("create credential file: %w", err)
	}
	// No hard links here: fall back to a direct exclusive create.
	return createDirect(r, base, data)
}

// createDirect creates base with O_EXCL and writes data. A failed write
// removes the partial file.
func createDirect(r *os.Root, base string, data []byte) (err error) {
	f, err := r.OpenFile(base, os.O_CREATE|os.O_EXCL|os.O_WRONLY, FilePerm)
	if err != nil {
		return fmt.Errorf("create credential file: %w", err)
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = r.Remove(base)
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("inspect credential file: %w", err)
	}
	if err = securePermissions(f, info, FilePerm, true); err != nil {
		return fmt.Errorf("secure credential file: %w", err)
	}
	if _, err = f.Write(data); err != nil {
		return fmt.Errorf("write credential file: %w", err)
	}
	if err = f.Sync(); err != nil {
		return fmt.Errorf("sync credential file: %w", err)
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("close credential file: %w", err)
	}
	return nil
}
