package lease

import (
	"context"
	"errors"
	"os"
	"time"
)

// ErrLockTimeout is returned when the advisory lock was not obtained within
// Config.LockWait.
var ErrLockTimeout = errors.New("timed out waiting for session lock")

const lockPoll = 20 * time.Millisecond

// fileLock is an advisory, process-wide exclusive lock on an open file. The
// kernel drops it if the holder dies, so a crash never leaves a stale lock.
type fileLock struct {
	f *os.File
}

// acquire polls tryLock until it succeeds, ctx ends or wait elapses.
func acquire(ctx context.Context, f *os.File, wait time.Duration) (*fileLock, error) {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(lockPoll)
	defer tick.Stop()
	for {
		ok, err := tryLock(f)
		if err != nil {
			return nil, err
		}
		if ok {
			return &fileLock{f: f}, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
			return nil, ErrLockTimeout
		case <-tick.C:
		}
	}
}

func (l *fileLock) release() {
	_ = unlock(l.f)
	_ = l.f.Close()
}
