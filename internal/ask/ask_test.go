package ask

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/get-offchat/offchat/internal/protocol"
)

var question = Question{Name: "otp", Prompt: "SMS code from the bank", Input: "digits", Command: "login --otp-stdin"}

func newServer(t *testing.T, ttl time.Duration) (*Server, *httptest.Server) {
	t.Helper()
	s, err := New(question, 2048, ttl)
	if err != nil {
		t.Fatal(err)
	}
	go s.expireAt(s.expires)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return s, ts
}

func call(t *testing.T, method, url, token string, body any) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, url, rd)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

// encryptAnswer does what the page does: RSA-OAEP to the request's key under the ask label.
func encryptAnswer(t *testing.T, view map[string]any, answer string) string {
	t.Helper()
	der, err := protocol.UnB64(view["pubkey"].(string))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	label := protocol.AskOAEPLabel(view["id"].(string), view["name"].(string), view["prompt"].(string), view["command"].(string), der)
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub.(*rsa.PublicKey), []byte(answer), label)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.B64(ct)
}

func TestAnswer(t *testing.T) {
	s, ts := newServer(t, time.Minute)
	base := ts.URL + "/api/requests/" + s.ID()

	if code, _ := call(t, "GET", base, "", nil); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := call(t, "GET", base, "wrong", nil); code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", code)
	}
	code, state := call(t, "GET", ts.URL+"/api/state", s.Token(), nil)
	if code != http.StatusOK || state["mode"] != "direct" || state["ask_signature"] != false {
		t.Fatalf("state %d %v", code, state)
	}
	code, view := call(t, "GET", base, s.Token(), nil)
	if code != http.StatusOK || view["kind"] != "ask" || view["prompt"] != question.Prompt || view["status"] != "pending" {
		t.Fatalf("view %d %v", code, view)
	}

	if code, out := call(t, "POST", base+"/approve", s.Token(), map[string]string{"ciphertext": encryptAnswer(t, view, "123456")}); code != http.StatusOK {
		t.Fatalf("approve %d %v", code, out)
	}
	answer, err := s.Wait(t.Context())
	if err != nil || string(answer) != "123456" {
		t.Fatalf("Wait = %q, %v", answer, err)
	}
	code, out := call(t, "POST", base+"/approve", s.Token(), map[string]string{"ciphertext": encryptAnswer(t, view, "999999")})
	if code != http.StatusConflict || out["error"] != "not_pending" {
		t.Errorf("a second answer: %d %v", code, out)
	}
}

func TestWrongLabelIsRejectedAndTheQuestionStaysOpen(t *testing.T) {
	s, ts := newServer(t, time.Minute)
	base := ts.URL + "/api/requests/" + s.ID()
	_, view := call(t, "GET", base, s.Token(), nil)
	view["prompt"] = "a different question"
	code, out := call(t, "POST", base+"/approve", s.Token(), map[string]string{"ciphertext": encryptAnswer(t, view, "1234")})
	if code != http.StatusBadRequest || out["error"] != "bad_ciphertext" {
		t.Fatalf("%d %v", code, out)
	}
	if _, now := call(t, "GET", base, s.Token(), nil); now["status"] != "pending" {
		t.Errorf("status %v", now["status"])
	}
}

func TestDenyAndExpiry(t *testing.T) {
	s, ts := newServer(t, time.Minute)
	if code, _ := call(t, "POST", ts.URL+"/api/requests/"+s.ID()+"/deny", s.Token(), map[string]string{}); code != http.StatusOK {
		t.Fatal(code)
	}
	if _, err := s.Wait(t.Context()); !errors.Is(err, ErrDenied) {
		t.Errorf("Wait = %v", err)
	}

	s, ts = newServer(t, 50*time.Millisecond)
	if _, err := s.Wait(t.Context()); !errors.Is(err, ErrExpired) {
		t.Errorf("Wait = %v", err)
	}
	if _, view := call(t, "GET", ts.URL+"/api/requests/"+s.ID(), s.Token(), nil); view["status"] != "expired" {
		t.Errorf("status %v", view["status"])
	}
}

func TestWaitStopsWithTheContext(t *testing.T) {
	s, _ := newServer(t, time.Minute)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("Wait = %v", err)
	}
}

func TestPageAndPathPrefix(t *testing.T) {
	s, ts := newServer(t, time.Minute)
	for _, prefix := range []string{"", "/offchat/" + s.ID()} {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+prefix+"/approve?id="+s.ID(), http.NoBody)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `src="js/approve.js"`) {
			t.Fatalf("prefix %q: %d", prefix, res.StatusCode)
		}
		if !strings.Contains(res.Header.Get("Content-Security-Policy"), "script-src 'self'") {
			t.Error("CSP header missing")
		}
		if code, _ := call(t, "GET", ts.URL+prefix+"/api/requests/"+s.ID(), s.Token(), nil); code != http.StatusOK {
			t.Errorf("API under prefix %q: %d", prefix, code)
		}
		for _, asset := range []string{"/js/approve.js", "/app.css", "/favicon.svg"} {
			res, err := http.DefaultClient.Do(must(http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+prefix+asset, http.NoBody)))
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Errorf("%s%s: %d", prefix, asset, res.StatusCode)
			}
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestQuestionValidation(t *testing.T) {
	for _, q := range []Question{
		{Name: "bad name", Prompt: "p", Input: "text", Command: "x"},
		{Name: "n", Prompt: " ", Input: "text", Command: "x"},
		{Name: "n", Prompt: "p", Input: "password", Command: "x"},
		{Name: "n", Prompt: "p", Input: "text", Command: "a\nb"},
	} {
		if _, err := New(q, 2048, time.Minute); err == nil {
			t.Errorf("New(%+v) should fail", q)
		}
	}
}
