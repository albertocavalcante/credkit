//go:build !windows && !darwin && !linux && !freebsd && !netbsd && !openbsd && !dragonfly

package lease

import (
	"errors"
	"os"
)

var errLockUnsupported = errors.New("session locking is unsupported on this platform")

func tryLock(*os.File) (bool, error) { return false, errLockUnsupported }

func unlock(*os.File) error { return nil }
