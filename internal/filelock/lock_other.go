//go:build !windows && !darwin && !linux && !freebsd && !netbsd && !openbsd && !dragonfly

package filelock

import "os"

func TryLock(*os.File) (bool, error) { return false, ErrUnsupported }

func Unlock(*os.File) error { return nil }
