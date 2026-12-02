package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/get-offchat/offchat/internal/client"
	"github.com/get-offchat/offchat/internal/httpapi"
)

const origin = "http://localhost:8740"

type env struct {
	t        *testing.T
	app      *App
	dir      string
	code     string
	approver *approver
	client   *client.Client
	reqBase  string
	clock    *fakeClock
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) get() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newEnv(t *testing.T, mods ...func(*Config)) *env {
	t.Helper()
	dir := t.TempDir()
	return startEnv(t, dir, mods...)
}

func startEnv(t *testing.T, dir string, mods ...func(*Config)) *env {
	t.Helper()
	cfg := Config{Origin: origin, DataDir: dir, Bind: "127.0.0.1", RequesterAuth: true,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for _, m := range mods {
		m(&cfg)
	}
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Shutdown(context.Background()) })
	code, err := app.SetupCode(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ap, rp := app.Ports()
	e := &env{t: t, app: app, dir: dir, code: code, reqBase: fmt.Sprintf("http://127.0.0.1:%d", rp)}
	e.approver = &approver{t: t, base: fmt.Sprintf("http://127.0.0.1:%d", ap), origin: origin,
		auth: &softAuth{rpID: "localhost", origin: origin, uv: true, counter: true}}
	e.client = client.New(e.reqBase, app.RequesterToken())
	return e
}

const secret = "correct horse battery staple ✓"

func (e *env) initVault() {
	e.t.Helper()
	if st, body := e.approver.setup(e.code); st != http.StatusCreated {
		e.t.Fatalf("setup: %d %v", st, body)
	}
	if st, body := e.approver.putItem("github", "github.com", "me@example.com", secret); st != http.StatusOK {
		e.t.Fatalf("put item: %d %v", st, body)
	}
}

func (e *env) request(command string) *client.Pending {
	e.t.Helper()
	p, err := e.client.Request(e.t.Context(), "github", command, 2048)
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

func (e *env) useFakeClock() {
	e.clock = &fakeClock{now: time.Unix(1_000_000, 0)}
	e.app.now = e.clock.get
}

func (e *env) audit() []map[string]any {
	raw, _ := os.ReadFile(filepath.Join(e.dir, "audit.log"))
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) == nil {
			out = append(out, rec)
		}
	}
	return out
}

func (e *env) raw(method, path string, body []byte, headers map[string]string) (int, map[string]any) {
	e.t.Helper()
	req, _ := http.NewRequestWithContext(e.t.Context(), method, e.reqBase+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+e.app.RequesterToken())
	for k, v := range headers {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func code(err error) string {
	var e *httpapi.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// ---- setup ----

func TestSetup(t *testing.T) {
	e := newEnv(t)
	if _, err := e.client.ListSecrets(t.Context()); code(err) != "vault_not_initialized" {
		t.Errorf("before setup: %v", err)
	}
	if st, body := e.approver.setup("WRONG-CODE"); st != http.StatusForbidden || body["error"] != "bad_setup_code" {
		t.Errorf("wrong code: %d %v", st, body)
	}
	e.approver.auth.uv = false
	if st, body := e.approver.setup(e.code); st != http.StatusBadRequest || body["error"] != "invalid_webauthn" {
		t.Errorf("no user verification: %d %v", st, body)
	}
	e.approver.auth.uv = true
	if st, body := e.approver.call(http.MethodPost, "/api/nonce", map[string]string{"op": "setup"}, "https://evil.example"); st != http.StatusForbidden || body["error"] != "bad_origin" {
		t.Errorf("foreign origin: %d %v", st, body)
	}
	e.initVault()
	if _, err := os.Stat(filepath.Join(e.dir, "setup-code")); !os.IsNotExist(err) {
		t.Error("the setup code must be deleted after setup")
	}
	if st, out := e.approver.call(http.MethodPost, "/api/nonce", map[string]string{"op": "setup"}); st != http.StatusConflict || out["error"] != "already_initialized" {
		t.Errorf("a second setup: %d %v", st, out)
	}
}

// ---- secrets ----

func TestApproveAndDeliverOnce(t *testing.T) {
	e := newEnv(t)
	e.initVault()
	p := e.request("gh auth login --with-token")
	if !strings.HasPrefix(p.ApproveURL, origin+"/approve?id=") {
		t.Errorf("approve_url %q", p.ApproveURL)
	}
	if st, body := e.approver.approve(p.ID, ""); st != http.StatusOK {
		t.Fatalf("approve: %d %v", st, body)
	}
	got, err := p.Wait(t.Context(), 10*time.Second)
	if err != nil || string(got) != secret {
		t.Fatalf("Wait = %q, %v", got, err)
	}
	if st, body := e.raw(http.MethodGet, "/requests/"+p.ID, nil, nil); st != http.StatusGone || body["error"] != "consumed" {
		t.Errorf("second collection: %d %v", st, body)
	}
	for _, rec := range e.audit() {
		if raw, _ := json.Marshal(rec); bytes.Contains(raw, []byte(secret)) {
			t.Fatal("the audit log must never hold the secret")
		}
	}
}

func TestLongPollWakesOnApproval(t *testing.T) {
	e := newEnv(t)
	e.initVault()
	p := e.request("echo x")
	go func() {
		time.Sleep(300 * time.Millisecond)
		e.approver.approve(p.ID, "")
	}()
	start := time.Now()
	if _, err := p.Wait(t.Context(), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 5*time.Second {
		t.Error("the long poll did not wake up")
	}
}

func TestApprovalIsBoundToTheRequest(t *testing.T) {
	e := newEnv(t)
	e.initVault()
	p := e.request("echo safe")
	if st, body := e.approver.approve(p.ID, "echo other"); st != http.StatusBadRequest || body["error"] != "invalid_webauthn" {
		t.Errorf("a signature for another command: %d %v", st, body)
	}
	other := e.request("echo other")
	v := e.approver.view(other.ID)
	_, der := requesterKey(t, v)
	_ = der
	// Replaying an assertion fails: the counter did not increase and the challenge differs.
	ch := []byte("anything")
	assertion := e.approver.auth.get(t, e.approver.creds[0], ch)
	body := map[string]any{"ciphertext": "AA", "assertion": assertion}
	if st, _ := e.approver.call(http.MethodPost, "/api/requests/"+other.ID+"/approve", body); st != http.StatusBadRequest {
		t.Errorf("a wrong ciphertext or challenge must fail: %d", st)
	}
}

func TestCiphertextLengthAndUnknownPasskey(t *testing.T) {
	e := newEnv(t)
	e.initVault()
	p := e.request("echo x")
	body := map[string]any{"ciphertext": "AAAA", "assertion": json.RawMessage(`{}`)}
	if st, out := e.approver.call(http.MethodPost, "/api/requests/"+p.ID+"/approve", body); st != http.StatusBadRequest {
		t.Errorf("short ciphertext: %d %v", st, out)
	}
	stranger, _ := e.approver.auth.create(t, []byte("x"), "")
	e.approver.creds[0], stranger = stranger, e.approver.creds[0]
	if st, out := e.approver.approve(p.ID, ""); st != http.StatusForbidden || out["error"] != "unknown_credential" {
		t.Errorf("unregistered passkey: %d %v", st, out)
	}
	e.approver.creds[0] = stranger
}

func TestDenyAndExpiry(t *testing.T) {
	e := newEnv(t)
	e.initVault()
	p := e.request("echo x")
	if st, _ := e.approver.call(http.MethodPost, "/api/requests/"+p.ID+"/deny", map[string]any{}); st != http.StatusOK {
		t.Fatal(st)
	}
	if _, err := p.Wait(t.Context(), 5*time.Second); !errors.Is(err, client.ErrDenied) {
		t.Errorf("Wait = %v", err)
	}
	if st, _ := e.approver.approve(p.ID, ""); st != http.StatusConflict {
		t.Errorf("approving a denied request: %d", st)
	}

	e.useFakeClock()
	p = e.request("echo y")
	e.approver.approve(p.ID, "") // approved but not collected
	e.clock.add(requestTTL + time.Second)
	if _, err := p.Wait(t.Context(), 5*time.Second); !errors.Is(err, client.ErrExpired) {
		t.Errorf("an uncollected approval must expire: %v", err)
	}
}

func TestExpiresInFollowsTheQueueClock(t *testing.T) {
	e := newEnv(t)
	e.initVault()
	e.useFakeClock()
	p := e.request("echo x")
	e.clock.add(2 * time.Minute)
	if v := e.approver.view(p.ID); v["expires_in"] != float64(180) {
		t.Errorf("expires_in %v", v["expires_in"])
	}
}

func TestTooManyPending(t *testing.T) {
	e := newEnv(t)
	e.initVault()
	for range maxPending {
		e.request("echo x")
	}
	if _, err := e.client.Request(t.Context(), "github", "echo x", 2048); code(err) != "too_many_pending" {
		t.Errorf("err = %v", err)
	}
}

type failingAudit struct{ on bool }

func (f *failingAudit) Append(context.Context, []byte) error {
	if f.on {
		return errors.New("disk full")
	}
	return nil
}
func (f *failingAudit) Close() error { return nil }

func TestFailedAuditBlocksApproval(t *testing.T) {
	e := newEnv(t)
	e.initVault()
	p := e.request("echo x")
	sink := &failingAudit{on: true}
	e.app.audit.sink = sink
	if st, body := e.approver.approve(p.ID, ""); st != http.StatusServiceUnavailable {
		t.Errorf("approve with a broken audit log: %d %v", st, body)
	}
	sink.on = false
	if v := e.approver.view(p.ID); v["status"] != "pending" {
		t.Errorf("status %v: an approval that cannot be recorded does not happen", v["status"])
	}
}

func TestSecretsNeverOnDisk(t *testing.T) {
	e := newEnv(t)
	e.initVault()
	p := e.request("echo x")
	e.approver.approve(p.ID, "")
	if _, err := p.Wait(t.Context(), 5*time.Second); err != nil {
		t.Fatal(err)
	}
	_ = filepath.Walk(e.dir, func(path string, info os.FileInfo, _ error) error {
		if info != nil && !info.IsDir() {
			raw, _ := os.ReadFile(path)
			if bytes.Contains(raw, []byte(secret)) {
				t.Errorf("%s holds the secret in plaintext", path)
			}
		}
		return nil
	})
}

// ---- requester door ----

func TestRequesterValidation(t *testing.T) {
	e := newEnv(t)
	e.initVault()
	jsonType := map[string]string{"Content-Type": "application/json"}
	pub := func() string { // a 2048-bit key from the client package's own generator
		p, err := e.client.Request(t.Context(), "github", "echo k", 2048)
		if err != nil {
			t.Fatal(err)
		}
		return e.approver.view(p.ID)["pubkey"].(string)
	}()
	cases := []struct {
		body, code string
	}{
		{`[]`, "bad_request"},
		{`{"secret":"no spaces","command":"x","pubkey":"` + pub + `"}`, "invalid_secret_name"},
		{`{"secret":"github","command":"a\nb","pubkey":"` + pub + `"}`, "invalid_command"},
		{`{"secret":"github","command":"x","pubkey":"AAAA"}`, "invalid_pubkey"},
		{`{"secret":"nope","command":"x","pubkey":"` + pub + `"}`, "unknown_secret"},
		{`{"kind":"other","command":"x"}`, "bad_request"},
	}
	for _, c := range cases {
		if st, out := e.raw(http.MethodPost, "/requests", []byte(c.body), jsonType); out["error"] != c.code {
			t.Errorf("%s: %d %v", c.body, st, out)
		}
	}
	if st, out := e.raw(http.MethodPost, "/requests", []byte(`{}`), map[string]string{"Content-Type": "text/plain"}); st != http.StatusUnsupportedMediaType {
		t.Errorf("content type: %d %v", st, out)
	}
	if st, _ := e.raw(http.MethodPost, "/requests", bytes.Repeat([]byte("x"), httpapi.MaxBody+1), jsonType); st != http.StatusRequestEntityTooLarge {
		t.Errorf("large body: %d", st)
	}
	if st, out := e.raw(http.MethodGet, "/secrets", nil, map[string]string{"Host": "evil.example"}); st != http.StatusMisdirectedRequest || out["error"] != "bad_host" {
		t.Errorf("foreign host: %d %v", st, out)
	}
	if st, _ := e.raw(http.MethodGet, "/requests/AAAAAAAAAAAAAAAAAAAAAA?wait=31", nil, nil); st != http.StatusBadRequest {
		t.Errorf("wait out of range: %d", st)
	}
	if st, _ := e.raw(http.MethodGet, "/api/state", nil, nil); st != http.StatusNotFound {
		t.Errorf("the requester door has no approver API: %d", st)
	}
	if _, err := client.New(e.reqBase, "wrong").ListSecrets(t.Context()); code(err) != "unauthorized" {
		t.Errorf("wrong token: %v", err)
	}
}

func TestRequesterAuthOffAndFixedToken(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.RequesterAuth = false })
	e.initVault()
	if _, err := client.New(e.reqBase, "").ListSecrets(t.Context()); err != nil {
		t.Errorf("no token needed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "requester-token")); !os.IsNotExist(err) {
		t.Error("no token file when authentication is off")
	}
	if _, err := loadRequesterToken(Config{RequesterAuth: true, RequesterToken: "short"}); err == nil {
		t.Error("short configured tokens must be refused")
	}
}

// ---- approver door ----

func TestStaticAndHeaders(t *testing.T) {
	e := newEnv(t)
	for path, want := range map[string]int{"/": 200, "/approve": 200, "/js/approve.js": 200, "/app.css": 200,
		"/web.go": 404, "/test/vectors.test.mjs": 404, "/../go.mod": 404, "/api/nope": 404} {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, e.approver.base+path, http.NoBody)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("%s: %d, want %d", path, res.StatusCode, want)
		}
		if !strings.Contains(res.Header.Get("Content-Security-Policy"), "default-src 'none'") {
			t.Errorf("%s: CSP missing", path)
		}
	}
}

func TestChangesNeedValidSignatureAndNonce(t *testing.T) {
	e := newEnv(t)
	e.initVault()
	nonce := e.approver.nonce("put-item")
	body := map[string]any{"nonce": "AAAA", "name": "x", "site": "", "account": "", "iv": "AAAAAAAAAAAAAAAA",
		"ct": "AAAAAAAAAAAAAAAAAAAAAAAA", "assertion": e.approver.auth.get(t, e.approver.creds[0], nonce)}
	if st, out := e.approver.call(http.MethodPost, "/api/items", body); out["error"] != "invalid_nonce" {
		t.Errorf("forged nonce: %d %v", st, out)
	}
	// A nonce issued for another operation is refused.
	other := e.approver.nonce("delete-item")
	body["nonce"] = bytesB64(other)
	if _, out := e.approver.call(http.MethodPost, "/api/items", body); out["error"] != "invalid_nonce" {
		t.Errorf("nonce for another op: %v", out)
	}
	// Floods of nonces do not evict one in use.
	good := e.approver.nonce("delete-item")
	for range 200 {
		e.approver.nonce("delete-item")
	}
	del := map[string]any{"nonce": bytesB64(good), "assertion": e.approver.auth.get(t, e.approver.creds[0], opChallengeFor("delete-item", good, "github"))}
	if st, out := e.approver.call(http.MethodPost, "/api/items/github/delete", del); st != http.StatusOK {
		t.Errorf("delete: %d %v", st, out)
	}
	if st, _ := e.approver.call(http.MethodPost, "/api/items/github/delete", del); st != http.StatusNotFound {
		t.Errorf("replayed delete: %d", st)
	}
}

func TestPasskeys(t *testing.T) {
	e := newEnv(t)
	e.initVault()
	ap := e.approver
	nonce := ap.nonce("add-credential")
	newCred, reg := ap.auth.create(t, opChallengeFor("register", nonce, "second"), "")
	body := map[string]any{"nonce": bytesB64(nonce), "name": "second", "registration": reg, "wrapped_master_key": wrappedFor(),
		"assertion": ap.auth.get(t, newCred, opChallengeFor2("add-credential", nonce, newCred.id, "second"))}
	if st, out := ap.call(http.MethodPost, "/api/credentials", body); st != http.StatusForbidden || out["error"] != "unknown_credential" {
		t.Errorf("a new passkey cannot vouch for itself: %d %v", st, out)
	}
	nonce = ap.nonce("add-credential")
	newCred, reg = ap.auth.create(t, opChallengeFor("register", nonce, "second"), "")
	body = map[string]any{"nonce": bytesB64(nonce), "name": "second", "registration": reg, "wrapped_master_key": wrappedFor(),
		"assertion": ap.auth.get(t, ap.creds[0], opChallengeFor2("add-credential", nonce, newCred.id, "second"))}
	if st, out := ap.call(http.MethodPost, "/api/credentials", body); st != http.StatusCreated {
		t.Fatalf("add: %d %v", st, out)
	}
	del := ap.signOp("delete-credential", newCred, ap.creds[0].id)
	if st, out := ap.call(http.MethodPost, "/api/credentials/"+bytesB64(ap.creds[0].id)+"/delete", del); st != http.StatusOK {
		t.Fatalf("delete the first with the second: %d %v", st, out)
	}
	last := ap.signOp("delete-credential", newCred, newCred.id)
	if st, out := ap.call(http.MethodPost, "/api/credentials/"+bytesB64(newCred.id)+"/delete", last); st != http.StatusConflict || out["error"] != "last_credential" {
		t.Errorf("the last passkey: %d %v", st, out)
	}
}

func TestSignCounterRegressionIsRefused(t *testing.T) {
	e := newEnv(t)
	e.initVault()
	e.approver.creds[0].count = 0 // a clone with an older counter
	e.approver.auth.counter = false
	if st, out := e.approver.putItem("x", "", "", "y"); st != http.StatusBadRequest || !contains(fmt.Sprint(out["message"]), "counter") {
		t.Errorf("%d %v", st, out)
	}
}

// ---- persistence ----

func TestRestartKeepsTheVaultAndRefusesAnotherOrigin(t *testing.T) {
	e := newEnv(t)
	e.initVault()
	_ = e.app.Shutdown(context.Background())
	again := startEnv(t, e.dir)
	if s, err := again.client.ListSecrets(t.Context()); err != nil || len(s) != 1 {
		t.Errorf("after restart: %v %v", s, err)
	}
	_ = again.app.Shutdown(context.Background())
	_, err := New(t.Context(), Config{Origin: "https://other.example", DataDir: e.dir, Bind: "127.0.0.1", RequesterAuth: true,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err == nil || !contains(err.Error(), "differs from the configured RP ID") {
		t.Errorf("another origin: %v", err)
	}
}

func TestOriginNormalization(t *testing.T) {
	for in, want := range map[string]string{
		"https://Vault.Example.com":     "https://vault.example.com",
		"https://vault.example.com:443": "https://vault.example.com",
		"https://vault.example.com/":    "https://vault.example.com",
		"http://localhost:8740":         "http://localhost:8740",
	} {
		c := Config{Origin: in}
		if err := c.Normalize(); err != nil || c.Origin != want {
			t.Errorf("%s: %q %v", in, c.Origin, err)
		}
	}
	for _, bad := range []string{"http://vault.example.com", "https://vault.example.com/path", "vault.example.com"} {
		c := Config{Origin: bad}
		if err := c.Normalize(); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}
