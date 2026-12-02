//go:build windows

package fsutil

// Windows has no directory fsync; the rename is as durable as NTFS makes it.
func syncDir(string) error { return nil }
