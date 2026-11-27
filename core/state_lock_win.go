//go:build windows

package core

import (
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// lockFile takes an exclusive lock on the lock sibling, waiting for another process to release it or for ctx to end.
func lockFile(ctx context.Context, f *os.File) error {
	for {
		err := windows.LockFileEx(windows.Handle(f.Fd()),
			windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, new(windows.Overlapped))
		if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func unlockFile(f *os.File) error {
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, new(windows.Overlapped))
}

// syncDirectory is a no-op: a directory cannot be opened as a file handle here.
func syncDirectory(string) error { return nil }

// lockingIsReal reports whether lockFile actually serializes across processes.
const lockingIsReal = true

// posixFileModes reports whether this platform honours POSIX permission bits.
const posixFileModes = false
