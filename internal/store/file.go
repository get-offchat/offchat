package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// fileVault keeps the revision inside vault.json. A save holds an exclusive lock on a sidecar file, so it
// is safe across threads and processes on one host (not across network file systems).
type fileVault struct {
	path string
	lock string
	mu   sync.Mutex
}

type fileAudit struct {
	path string
	mu   sync.Mutex
}

func openFiles(dir string) (Vault, Audit, error) {
	if dir == "" {
		return nil, nil, errors.New("file storage needs a data directory")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	return &fileVault{path: filepath.Join(dir, "vault.json"), lock: filepath.Join(dir, ".vault.json.lock")},
		&fileAudit{path: filepath.Join(dir, "audit.log")}, nil
}

type fileBody struct {
	Revision int64           `json:"revision"`
	Doc      json.RawMessage `json:"doc"`
}

func (v *fileVault) Load(context.Context) ([]byte, int64, error) {
	raw, err := os.ReadFile(v.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	var body fileBody
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, 0, fmt.Errorf("%s: %w", v.path, err)
	}
	return body.Doc, body.Revision, nil
}

func (v *fileVault) Save(ctx context.Context, doc []byte, expected int64) (int64, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	unlock, err := lockFile(v.lock)
	if err != nil {
		return 0, err
	}
	defer unlock()
	_, current, err := v.Load(ctx)
	if err != nil {
		return 0, err
	}
	if current != expected {
		return 0, ErrConflict
	}
	body, err := json.MarshalIndent(fileBody{Revision: current + 1, Doc: doc}, "", "  ")
	if err != nil {
		return 0, err
	}
	if err := WriteFileAtomic(v.path, append(body, '\n')); err != nil {
		return 0, err
	}
	return current + 1, nil
}

func (v *fileVault) Close() error { return nil }

func (a *fileAudit) Append(_ context.Context, record []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.OpenFile(a.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(record, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (a *fileAudit) Close() error { return nil }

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
