// Package ask serves one question from inside the offchat process: the answer page and a small API on
// loopback, reachable through a tunnel when the person answers from another device.
//
// The answer is encrypted on the answering device to a one-time RSA key that never leaves this process,
// under a label that binds the request, the question and the command (protocol.AskOAEPLabel). Every API
// call needs the request's access token, which travels in the link's fragment and in a 0600 file for
// `offchat answer`; whoever has the link can answer, nobody else can.
package ask

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/get-offchat/offchat/internal/protocol"
	"github.com/get-offchat/offchat/web"
)

// Errors that end a question without an answer.
var (
	ErrDenied  = errors.New("the request was denied")
	ErrExpired = errors.New("the request expired")
)

// Question is what the person is asked, and for which command.
type Question struct {
	Name    string // names the question (audit log, allowed-commands lists); protocol.NameRE
	Prompt  string // shown to the person, quoted as the requester's
	Input   string // "text" or "digits"
	Command string // the command that receives the answer, exactly as it will run
}

// Validate checks the question against the protocol's rules.
func (q Question) Validate() error {
	if !protocol.NameRE.MatchString(q.Name) {
		return fmt.Errorf("name must match %s", protocol.NameRE)
	}
	if err := protocol.ValidatePrompt(q.Prompt); err != nil {
		return err
	}
	if q.Input != "text" && q.Input != "digits" {
		return errors.New(`input must be "text" or "digits"`)
	}
	return protocol.ValidateCommand(q.Command)
}

// Server serves one question until it is answered, denied or expired.
type Server struct {
	q       Question
	id      string
	token   string
	key     *rsa.PrivateKey
	pubDER  []byte
	created time.Time
	expires time.Time

	mu     sync.Mutex
	status string // pending | answered | denied | expired
	answer []byte
	done   chan struct{}

	httpServer *http.Server
	listener   net.Listener
}

// New prepares a question with a fresh one-time key of keyBits bits. It is not reachable until Start.
func New(q Question, keyBits int, ttl time.Duration) (*Server, error) {
	if err := q.Validate(); err != nil {
		return nil, err
	}
	key, err := rsa.GenerateKey(rand.Reader, keyBits)
	if err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	return &Server{
		q: q, id: protocol.B64(randomBytes(16)), token: protocol.B64(randomBytes(32)),
		key: key, pubDER: pubDER, created: now, expires: now.Add(ttl),
		status: "pending", done: make(chan struct{}),
	}, nil
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand.Read never fails on supported platforms
	return b
}

// ID is the request id.
func (s *Server) ID() string { return s.id }

// Token is the access token that the link and `offchat answer` carry.
func (s *Server) Token() string { return s.token }

// Expires is when the question stops accepting answers.
func (s *Server) Expires() time.Time { return s.expires }

// Start listens on addr (for example "127.0.0.1:0") and serves until Close. It returns the base URL.
func (s *Server) Start(ctx context.Context, addr string) (string, error) {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	s.listener = ln
	s.httpServer = &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = s.httpServer.Serve(ln) }()
	go s.expireAt(s.expires)
	return "http://" + ln.Addr().String(), nil
}

// Link is the answer page's URL under base (with any path prefix), carrying the access token.
func (s *Server) Link(base string) string {
	return strings.TrimRight(base, "/") + "/approve?id=" + s.id + "#t=" + s.token
}

// Wait blocks until the question is answered (returning the plaintext), denied, expired or ctx ends.
func (s *Server) Wait(ctx context.Context) ([]byte, error) {
	select {
	case <-s.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch s.status {
	case "answered":
		answer := s.answer
		s.answer = nil
		return answer, nil
	case "denied":
		return nil, ErrDenied
	default:
		return nil, ErrExpired
	}
}

// Close stops serving, also when ctx is already cancelled. A page that is still open then reports that
// the request is gone.
func (s *Server) Close(ctx context.Context) error {
	if s.httpServer == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	return s.httpServer.Shutdown(ctx)
}

func (s *Server) expireAt(t time.Time) {
	time.Sleep(time.Until(t))
	s.finish("expired", nil)
}

// finish moves a pending question to its final status once; later calls do nothing.
func (s *Server) finish(status string, answer []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status != "pending" {
		return false
	}
	s.status, s.answer = status, answer
	close(s.done)
	return true
}

// ---- HTTP ----

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; " +
	"connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

const maxBody = 64 * 1024

// Handler serves the page and the API. Paths are matched by their ending, so the handler works under
// any path prefix that a tunnel adds (for example tailscale serve --set-path).
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		s.route(w, r)
	})
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if i := strings.Index(p, "/api/"); i >= 0 {
		s.api(w, r, p[i+len("/api/"):])
		return
	}
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	switch {
	case strings.HasSuffix(p, "/approve"):
		serveFile(w, "approve.html")
	case strings.HasSuffix(p, "/app.css"):
		serveFile(w, "app.css")
	case strings.HasSuffix(p, "/favicon.svg"):
		serveFile(w, "favicon.svg")
	case strings.Contains(p, "/js/"):
		serveFile(w, "js/"+path.Base(p))
	default:
		writeError(w, http.StatusNotFound, "not_found", "not found")
	}
}

func serveFile(w http.ResponseWriter, name string) {
	b, err := fs.ReadFile(web.FS, name)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	w.Header().Set("Content-Type", mime.TypeByExtension(path.Ext(name)))
	_, _ = w.Write(b) //nolint:gosec // G705: embedded static files, not request data
}

func (s *Server) authorized(r *http.Request) bool {
	given, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && subtle.ConstantTimeCompare([]byte(given), []byte(s.token)) == 1
}

func (s *Server) api(w http.ResponseWriter, r *http.Request, rest string) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing or wrong access token; open the full link")
		return
	}
	switch {
	case rest == "state" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, s.state())
	case rest == "requests/"+s.id && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, s.view())
	case rest == "requests/"+s.id+"/approve" && r.Method == http.MethodPost:
		s.approve(w, r)
	case rest == "requests/"+s.id+"/deny" && r.Method == http.MethodPost:
		if !s.finish("denied", nil) {
			s.notPending(w)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "denied"})
	case strings.HasPrefix(rest, "requests/"):
		writeError(w, http.StatusNotFound, "not_found", "no such request")
	default:
		writeError(w, http.StatusNotFound, "not_found", "not found")
	}
}

// state tells the page that this is a question answered directly: no vault, no passkey.
func (s *Server) state() map[string]any {
	return map[string]any{
		"mode": "direct", "initialized": false, "ask_signature": false, "rp_id": "",
		"credentials": []any{}, "items": []any{}, "pending": []any{}, "policies": []any{},
	}
}

func (s *Server) view() map[string]any {
	s.mu.Lock()
	status := s.status
	s.mu.Unlock()
	if status == "answered" {
		status = "approved"
	}
	return map[string]any{
		"id": s.id, "kind": "ask", "name": s.q.Name, "prompt": s.q.Prompt, "input": s.q.Input,
		"command": s.q.Command, "pubkey": protocol.B64(s.pubDER),
		"created_at": iso(s.created), "expires_at": iso(s.expires),
		"expires_in": max(0, int(time.Until(s.expires).Round(time.Second).Seconds())),
		"status":     status, "item": nil, "policy": nil,
	}
}

func iso(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

func (s *Server) approve(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Ciphertext string `json:"ciphertext"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	ct, err := protocol.UnB64(body.Ciphertext)
	if err != nil || len(ct) != s.key.Size() {
		writeError(w, http.StatusBadRequest, "bad_request", "ciphertext must be base64url and match the key size")
		return
	}
	label := protocol.AskOAEPLabel(s.id, s.q.Name, s.q.Prompt, s.q.Command, s.pubDER)
	answer, err := rsa.DecryptOAEP(sha256.New(), nil, s.key, ct, label)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_ciphertext", "the answer was not encrypted for this request")
		return
	}
	if len(answer) == 0 || len(answer) > protocol.MaxAnswerBytes {
		clear(answer)
		writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("the answer must be 1-%d bytes", protocol.MaxAnswerBytes))
		return
	}
	if !s.finish("answered", answer) {
		clear(answer)
		s.notPending(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "approved"})
}

func (s *Server) notPending(w http.ResponseWriter) {
	s.mu.Lock()
	status := s.status
	s.mu.Unlock()
	writeError(w, http.StatusConflict, "not_pending", "request is already "+status)
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "send application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "malformed JSON body")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"error": code, "message": message})
}
