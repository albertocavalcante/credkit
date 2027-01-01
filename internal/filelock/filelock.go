// Package filelock holds advisory locks on open files, shared by the packages
// that serialize processes.
package filelock

import "errors"

// ErrUnsupported is returned by TryLock where advisory locking does not exist
// or the filesystem refuses it (some network mounts).
var ErrUnsupported = errors.New("advisory locking unsupported")
