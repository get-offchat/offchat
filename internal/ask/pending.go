package ask

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/get-offchat/offchat/internal/fsutil"
)

// Pending describes an open question so that `offchat answer` can find it. The file is readable only
// by its owner: it carries the access token.
type Pending struct {
	ID      string    `json:"id"`
	URL     string    `json:"url"`   // the loopback base URL of the answer server
	Token   string    `json:"token"` // the access token
	Name    string    `json:"name"`
	Prompt  string    `json:"prompt"`
	Command string    `json:"command"`
	Expires time.Time `json:"expires"`
}

// PendingDir is where open questions are listed: $XDG_STATE_HOME/offchat/pending (usually
// ~/.local/state/offchat/pending), or %LOCALAPPDATA%\offchat\pending on Windows.
func PendingDir() (string, error) {
	if runtime.GOOS == "windows" {
		if d := os.Getenv("LOCALAPPDATA"); d != "" {
			return filepath.Join(d, "offchat", "pending"), nil
		}
	}
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		return filepath.Join(d, "offchat", "pending"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "state", "offchat", "pending"), nil
}

// Publish writes the pending file for s, served at base. The returned function removes it.
func (s *Server) Publish(base string) (func(), error) {
	dir, err := PendingDir()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	b, err := json.Marshal(Pending{ID: s.id, URL: base, Token: s.token, Name: s.q.Name, Prompt: s.q.Prompt,
		Command: s.q.Command, Expires: s.expires})
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, s.id+".json")
	if err := fsutil.WriteFileAtomic(path, b); err != nil {
		return nil, err
	}
	return func() { _ = os.Remove(path) }, nil
}

// ListPending returns the open questions, oldest first. Expired or unreadable entries are skipped
// (and expired ones removed).
func ListPending() ([]Pending, error) {
	dir, err := PendingDir()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Pending
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(path) //nolint:gosec // our own state directory
		if err != nil {
			continue
		}
		var p Pending
		if json.Unmarshal(raw, &p) != nil {
			continue
		}
		if time.Now().After(p.Expires) {
			_ = os.Remove(path)
			continue
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Expires.Before(out[j].Expires) })
	return out, nil
}
