package lease

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/albertocavalcante/credkit/internal/filelock"
)

// ErrLockTimeout is returned when the advisory lock was not obtained within
// Config.LockWait.
var ErrLockTimeout = errors.New("timed out waiting for session lock")

// errLockUnsupported marks a platform or filesystem without advisory locking.
// The provider then runs without the lock and warns.
var errLockUnsupported = filelock.ErrUnsupported

// lockAttempt is filelock.TryLock behind a seam so tests can simulate platforms
// or filesystems without locking.
var lockAttempt = filelock.TryLock

const lockPoll = 20 * time.Millisecond

// fileLock is an advisory, process-wide exclusive lock on an open file. The
// kernel drops it if the holder dies, so a crash never leaves a stale lock.
type fileLock struct {
	f *os.File
}

// acquire polls filelock.TryLock until it succeeds, ctx ends or wait elapses. A negative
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
	_ = filelock.Unlock(l.f)
	_ = l.f.Close()
}
