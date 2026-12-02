package run

import (
	"bytes"
	"errors"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// MinMaskBytes is the shortest secret that is masked; shorter ones would garble unrelated output.
const MinMaskBytes = 4

var replacement = []byte("***")

// maskedForms returns the secret as it is and as it appears in URLs and form bodies, longest first.
func maskedForms(secret []byte) [][]byte {
	seen := map[string]bool{}
	var forms [][]byte
	for _, f := range []string{string(secret), url.PathEscape(string(secret)), url.QueryEscape(string(secret))} {
		if !seen[f] {
			seen[f] = true
			forms = append(forms, []byte(f))
		}
	}
	sort.SliceStable(forms, func(i, j int) bool { return len(forms[i]) > len(forms[j]) })
	return forms
}

// Masker replaces a secret in one output stream. Write chunks as they arrive; it forwards what is safe
// at once and holds back only a tail that could be the start of the secret. There is no timer: writing
// a held tail early would leak the start of the secret.
type Masker struct {
	w       io.Writer
	forms   [][]byte
	starts  [256]bool
	pattern *regexp.Regexp
	held    []byte
}

// NewMasker returns a Masker that writes to w.
func NewMasker(w io.Writer, secret []byte) *Masker {
	m := &Masker{w: w, forms: maskedForms(secret)}
	quoted := make([]string, len(m.forms))
	for i, f := range m.forms {
		quoted[i] = regexp.QuoteMeta(string(f))
		m.starts[f[0]] = true
	}
	// At one position the first alternative wins, and the forms are longest first.
	m.pattern = regexp.MustCompile(strings.Join(quoted, "|"))
	return m
}

// Write masks p and writes what is safe so far. It reports len(p) on success.
func (m *Masker) Write(p []byte) (int, error) {
	data := m.pattern.ReplaceAllLiteral(append(m.held, p...), replacement)
	keep := m.partialTail(data)
	m.held = append(m.held[:0], data[len(data)-keep:]...)
	if _, err := m.w.Write(data[:len(data)-keep]); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Flush writes the held tail; call it once the stream has ended.
func (m *Masker) Flush() error {
	held := m.held
	m.held = nil
	_, err := m.w.Write(held)
	return err
}

// partialTail is the length of the longest tail of data that is a proper prefix of a masked form.
func (m *Masker) partialTail(data []byte) int {
	for i := max(0, len(data)-len(m.forms[0])+1); i < len(data); i++ {
		if !m.starts[data[i]] { // cheap test first: most positions cannot start a form
			continue
		}
		tail := data[i:]
		for _, f := range m.forms {
			if len(f) > len(tail) && bytes.HasPrefix(f, tail) {
				return len(data) - i
			}
		}
	}
	return 0
}

// Pump copies r to a Masker over w until r ends, then flushes. If w fails (for example the reader of
// offchat's own output went away), it stops reading so that the command gets EPIPE on its next write.
func Pump(w io.Writer, r io.ReadCloser, secret []byte) error {
	defer func() { _ = r.Close() }()
	m := NewMasker(w, secret)
	buf := make([]byte, 64*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if _, werr := m.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if errors.Is(err, io.EOF) {
			return m.Flush()
		}
		if err != nil {
			return err
		}
	}
}
