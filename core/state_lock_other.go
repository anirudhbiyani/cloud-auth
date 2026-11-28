//go:build !unix && !windows

package core

// syncDirectory is a no-op where a directory cannot be opened as a file handle.
func syncDirectory(string) error { return nil }

// lockingIsReal reports whether the state lock actually serializes across processes: gofrs/flock implements none here.
const lockingIsReal = false

// posixFileModes reports whether this platform honours POSIX permission bits.
const posixFileModes = false
