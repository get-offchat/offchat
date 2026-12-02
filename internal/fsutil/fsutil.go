// Package fsutil writes the small private files offchat keeps: its configuration, the vault, the
// server's setup code and token, and the pending questions that `offchat answer` reads.
package fsutil

import (
	"os"
	"path/filepath"
)

// WriteFileAtomic writes data to path (mode 0600) through a temporary file, fsync and rename, then
// fsyncs the directory, so a crash leaves either the old or the new file.
func WriteFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp") // created 0600
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}
