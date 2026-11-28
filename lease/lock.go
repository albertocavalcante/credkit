package lease

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
)

// ErrLockTimeout is returned when the advisory lock was not obtained within
// Config.LockWait.
var ErrLockTimeout = errors.New("timed out waiting for session lock")

// errLockUnsupported is returned by tryLock where advisory locking does not
// exist or the filesystem refuses it (some network mounts). The provider then
// runs without the lock and warns.
var errLockUnsupported = errors.New("advisory locking unsupported")

// lockAttempt is tryLock behind a seam so tests can simulate platforms or
// filesystems without locking.
var lockAttempt = tryLock

const lockPoll = 20 * time.Millisecond

// fileLock is an advisory, process-wide exclusive lock on an open file. The
// kernel drops it if the holder dies, so a crash never leaves a stale lock.
type fileLock struct {
	f *os.File
}

// acquire polls tryLock until it succeeds, ctx ends or wait elapses. A negative
// wait has no deadline: only ctx ends it.
func acquire(ctx context.Context, f *os.File, wait time.Duration) (*fileLock, error) {
	var expired <-chan time.Time
	if wait >= 0 {
		deadline := time.NewTimer(wait)
		defer deadline.Stop()
		expired = deadline.C
	}
	tick := time.NewTicker(lockPoll)
	defer tick.Stop()
	for {
		ok, err := lockAttempt(f)
		if err != nil {
			return nil, err
		}
		if ok {
			return &fileLock{f: f}, nil
		}
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				// A deadline racing LockWait (such as Finish's cleanup bound)
				// is still a lock timeout; keep the context error matchable.
				return nil, fmt.Errorf("%w: %w", ErrLockTimeout, ctx.Err())
			}
			return nil, ctx.Err()
		case <-expired:
			return nil, ErrLockTimeout
		case <-tick.C:
		}
	}
}

func (l *fileLock) release() {
	if l == nil {
		return
	}
	_ = unlock(l.f)
	_ = l.f.Close()
}
