package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"testing"
)

// conformance checks the contract every backend keeps. PostgreSQL and MongoDB run when
// OFFCHAT_TEST_POSTGRES_URL or OFFCHAT_TEST_MONGODB_URL points at a scratch database (CI does this);
// the tests drop what they create.
func conformance(t *testing.T, v Vault, a Audit) {
	t.Helper()
	ctx := t.Context()
	doc, rev, err := v.Load(ctx)
	if err != nil || doc != nil || rev != 0 {
		t.Fatalf("empty store: %q %d %v", doc, rev, err)
	}
	if rev, err = v.Save(ctx, []byte(`{"n":0,"items":{"a.b":1}}`), 0); err != nil || rev != 1 {
		t.Fatalf("create: %d %v", rev, err)
	}
	if _, err := v.Save(ctx, []byte(`{}`), 0); !errors.Is(err, ErrConflict) {
		t.Errorf("a second create must conflict, got %v", err)
	}
	if _, err := v.Save(ctx, []byte(`{}`), 7); !errors.Is(err, ErrConflict) {
		t.Errorf("a stale revision must conflict, got %v", err)
	}
	doc, rev, err = v.Load(ctx)
	if err != nil || rev != 1 {
		t.Fatalf("load: %d %v", rev, err)
	}
	var parsed map[string]any
	if json.Unmarshal(doc, &parsed) != nil || parsed["items"].(map[string]any)["a.b"] != float64(1) {
		t.Errorf("document did not round-trip (dots in keys must survive): %s", doc)
	}

	// Concurrent compare-and-swap increments: no update may be lost.
	const writers, each = 4, 10
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			for range each {
				for {
					raw, rev, err := v.Load(ctx)
					if err != nil {
						t.Error(err)
						return
					}
					var d struct{ N int }
					_ = json.Unmarshal(raw, &d)
					_, err = v.Save(ctx, fmt.Appendf(nil, `{"n":%d}`, d.N+1), rev)
					if errors.Is(err, ErrConflict) {
						continue
					}
					if err != nil {
						t.Error(err)
					}
					break
				}
			}
		})
	}
	wg.Wait()
	raw, _, _ := v.Load(ctx)
	var d struct{ N int }
	_ = json.Unmarshal(raw, &d)
	if d.N != writers*each {
		t.Errorf("lost updates: n = %d, want %d", d.N, writers*each)
	}

	for i := range 3 {
		if err := a.Append(ctx, fmt.Appendf(nil, `{"event":"e%d"}`, i)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFiles(t *testing.T) {
	dir := t.TempDir()
	v, a, err := Open(t.Context(), "", dir)
	if err != nil {
		t.Fatal(err)
	}
	conformance(t, v, a)
	log, err := os.ReadFile(dir + "/audit.log")
	if err != nil || string(log) != "{\"event\":\"e0\"}\n{\"event\":\"e1\"}\n{\"event\":\"e2\"}\n" {
		t.Errorf("audit log %q %v", log, err)
	}
	for _, name := range []string{"vault.json", "audit.log"} {
		if runtime.GOOS == "windows" {
			break // no Unix permission bits; the data directory's ACL protects the files
		}
		if info, err := os.Stat(dir + "/" + name); err == nil && info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s is readable by others: %v", name, info.Mode().Perm())
		}
	}
}

func TestPostgres(t *testing.T) {
	url := os.Getenv("OFFCHAT_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("set OFFCHAT_TEST_POSTGRES_URL to a scratch database")
	}
	v, a, err := Open(t.Context(), url, "")
	if err != nil {
		t.Fatal(err)
	}
	pv := v.(*postgresVault)
	if _, err := pv.pool.Exec(t.Context(), `TRUNCATE offchat_vault, offchat_audit`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	conformance(t, v, a)
}

func TestMongo(t *testing.T) {
	url := os.Getenv("OFFCHAT_TEST_MONGODB_URL")
	if url == "" {
		t.Skip("set OFFCHAT_TEST_MONGODB_URL to a scratch database")
	}
	v, a, err := Open(t.Context(), url, "")
	if err != nil {
		t.Fatal(err)
	}
	mv := v.(*mongoVault)
	if err := mv.col.Database().Drop(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	conformance(t, v, a)
}

func TestUnknownScheme(t *testing.T) {
	if _, _, err := Open(t.Context(), "redis://x", ""); err == nil {
		t.Error("unknown schemes must fail")
	}
	if Backend("postgresql://user:secret@host/db") != "postgresql" {
		t.Error("Backend must name the scheme only")
	}
}
