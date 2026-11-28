//go:build !windows && !darwin && !linux && !freebsd && !netbsd && !openbsd && !dragonfly

package lease

import "os"

func tryLock(*os.File) (bool, error) { return false, errLockUnsupported }

func unlock(*os.File) error { return nil }
