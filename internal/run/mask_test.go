package run

import (
	"bytes"
	"errors"
	"io"
	"net/url"
	"strings"
	"testing"
)

var secret = []byte("p@ss word/✓")

func maskChunks(t *testing.T, secret []byte, chunks ...[]byte) string {
	t.Helper()
	var out bytes.Buffer
	m := NewMasker(&out, secret)
	for _, c := range chunks {
		if _, err := m.Write(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Flush(); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestForms(t *testing.T) {
	forms := maskedForms(secret)
	want := map[string]bool{string(secret): true, url.PathEscape(string(secret)): true, url.QueryEscape(string(secret)): true}
	if len(forms) != len(want) {
		t.Fatalf("got %d forms, want %d", len(forms), len(want))
	}
	for i, f := range forms {
		if !want[string(f)] {
			t.Errorf("unexpected form %q", f)
		}
		if i > 0 && len(f) > len(forms[i-1]) {
			t.Error("forms must be longest first")
		}
	}
	if got := maskedForms([]byte("plain")); len(got) != 1 {
		t.Errorf("identical forms are listed once, got %q", got)
	}
}

func TestEveryFormIsMasked(t *testing.T) {
	for _, f := range maskedForms(secret) {
		if got := maskChunks(t, secret, []byte("a "), f, []byte(" b")); got != "a *** b" {
			t.Errorf("form %q: got %q", f, got)
		}
	}
}

func TestSecretSplitAtEveryPosition(t *testing.T) {
	data := []byte("before " + string(secret) + " middle " + url.QueryEscape(string(secret)) + " after")
	want := "before *** middle *** after"
	for i := 0; i <= len(data); i++ {
		for j := i; j <= len(data); j++ {
			if got := maskChunks(t, secret, data[:i], data[i:j], data[j:]); got != want {
				t.Fatalf("split at %d,%d: got %q", i, j, got)
			}
		}
	}
}

func TestByteByByte(t *testing.T) {
	data := string(secret) + string(secret) + "x" + string(secret[:len(secret)-1])
	var chunks [][]byte
	for i := range len(data) {
		chunks = append(chunks, []byte{data[i]})
	}
	if got, want := maskChunks(t, secret, chunks...), "******x"+string(secret[:len(secret)-1]); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestOnlyAPossibleStartIsHeldBack(t *testing.T) {
	var out bytes.Buffer
	m := NewMasker(&out, []byte("secret"))
	step := func(in, want string) {
		t.Helper()
		out.Reset()
		if _, err := m.Write([]byte(in)); err != nil {
			t.Fatal(err)
		}
		if out.String() != want {
			t.Errorf("Write(%q) wrote %q, want %q", in, out.String(), want)
		}
	}
	step("progress 10%\n", "progress 10%\n") // unrelated output is not delayed
	step("token: sec", "token: ")
	step("ond", "second")
	step("sec", "")
	out.Reset()
	if err := m.Flush(); err != nil || out.String() != "sec" {
		t.Errorf("Flush wrote %q, %v", out.String(), err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestPumpStopsWhenTheSinkFails(t *testing.T) {
	r, w := io.Pipe()
	done := make(chan error)
	go func() { done <- Pump(failingWriter{}, r, []byte("secret")) }()
	if _, err := w.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Fatal("Pump must report the failed sink")
	}
	if _, err := w.Write([]byte("more")); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("the reading end must be closed, got %v", err)
	}
}

func TestPumpMasks(t *testing.T) {
	var out bytes.Buffer
	if err := Pump(&out, io.NopCloser(strings.NewReader("a secr"+"et b")), []byte("secret")); err != nil {
		t.Fatal(err)
	}
	if out.String() != "a *** b" {
		t.Errorf("got %q", out.String())
	}
}
