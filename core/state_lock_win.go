//go:build windows

package core

// syncDirectory is a no-op: a directory cannot be opened as a file handle here.
func syncDirectory(string) error { return nil }

// lockingIsReal reports whether the state lock actually serializes across processes.
const lockingIsReal = true

// posixFileModes reports whether this platform honours POSIX permission bits.
const posixFileModes = false
