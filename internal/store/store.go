// Package store keeps the server's vault document and audit log.
//
// The vault is small (a few passkeys, items and policies), so it is stored as one JSON document with a
// revision that increases on every save. Writers use compare-and-swap on the revision, which maps onto a
// file, a single PostgreSQL row or a single MongoDB document, and stays correct with several server
// processes on one database. Backends only ever see ciphertext and metadata.
//
//	file (default)   <data-dir>/vault.json and <data-dir>/audit.log
//	postgresql://... PostgreSQL
//	mongodb://...    MongoDB
package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// ErrConflict means the stored revision is not the one the writer expected.
var ErrConflict = errors.New("the vault was changed concurrently")

// Vault holds the vault document.
type Vault interface {
	// Load returns the document (JSON) and its revision, or (nil, 0) before anything was saved.
	Load(ctx context.Context) ([]byte, int64, error)
	// Save stores doc if the current revision is expected (0 means "create") and returns the new
	// revision, or ErrConflict.
	Save(ctx context.Context, doc []byte, expected int64) (int64, error)
	Close() error
}

// Audit appends audit records (JSON objects). Records are never changed or deleted by the server.
type Audit interface {
	Append(ctx context.Context, record []byte) error
	Close() error
}

// Open opens the backend that url names, with dataDir for the file backend.
func Open(ctx context.Context, url, dataDir string) (Vault, Audit, error) {
	scheme, _, _ := strings.Cut(url, ":")
	switch strings.ToLower(scheme) {
	case "", "file":
		return openFiles(dataDir)
	case "postgres", "postgresql":
		return openPostgres(ctx, url)
	case "mongodb", "mongodb+srv":
		return openMongo(ctx, url)
	default:
		return nil, nil, fmt.Errorf("unsupported storage URL scheme %q (use file, postgresql:// or mongodb://)", scheme)
	}
}

// Backend names the kind of storage in url, for logs (never the URL: it may hold a password).
func Backend(url string) string {
	scheme, _, _ := strings.Cut(url, ":")
	if scheme == "" {
		return "file"
	}
	return strings.ToLower(scheme)
}
