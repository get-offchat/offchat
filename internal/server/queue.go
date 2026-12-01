package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net/http"
	"sync"
	"time"

	"github.com/get-offchat/offchat/internal/protocol"
)

// Limits of the request queue.
const (
	requestTTL     = 5 * time.Minute
	maxPending     = 20
	maxWaitSeconds = 30
	purgeAfter     = 10 * time.Minute // how long finished requests are remembered (for 410 and final states)
	nonceTTL       = 5 * time.Minute
)

// request is one pending request. Requests live in memory: a restart drops them and requesters ask again,
// which is also why one vault is served by one server process.
type request struct {
	id        string
	kind      string // "secret" or "ask"
	name      string // the vault item, or the question's name
	prompt    string // kind "ask"
	input     string // kind "ask": "text" or "digits"
	command   string
	pubkeyDER []byte
	keyBytes  int // an RSA-OAEP ciphertext for this key has exactly this length
	created   time.Time
	expires   time.Time
	// pending | approved | delivering (being sent to the requester) | consumed | denied | expired
	status     string
	ciphertext []byte
	finished   time.Time
}

func (r *request) visibleStatus() string {
	if r.status == "delivering" {
		return "approved"
	}
	return r.status
}

// subject is what the request is for, as it appears in views and in the audit log.
func (r *request) subject() fields { return subjectFields(r.kind, r.name, r.prompt) }

func subjectFields(kind, name, prompt string) fields {
	if kind == "ask" {
		return fields{"kind": "ask", "name": name, "prompt": prompt}
	}
	return fields{"secret": name}
}

func (r *request) pubkeySHA256() string {
	h := sha256.Sum256(r.pubkeyDER)
	return protocol.B64(h[:])
}

// approveChallenge is what the approver's passkey signs; for a question it also binds the typed answer.
func (r *request) approveChallenge(ciphertext []byte) []byte {
	if r.kind == "ask" {
		return protocol.ApproveAskChallenge(r.id, r.name, r.prompt, r.command, r.pubkeyDER, ciphertext)
	}
	return protocol.ApproveChallenge(r.id, r.name, r.command, r.pubkeyDER)
}

// view is the request as the approval page sees it. now is the queue's clock, so expires_in agrees with
// how the queue decides expiry, and pages never depend on the device's clock.
func (r *request) view(now time.Time) map[string]any {
	v := map[string]any{
		"id": r.id, "kind": r.kind, "command": r.command, "pubkey": protocol.B64(r.pubkeyDER),
		"created_at": isoTime(r.created), "expires_at": isoTime(r.expires),
		"expires_in": max(0, int(r.expires.Sub(now).Round(time.Second).Seconds())),
		"status":     r.visibleStatus(),
	}
	for k, val := range r.subject() {
		v[k] = val
	}
	if r.kind == "ask" {
		v["input"] = r.input
	}
	return v
}

type queue struct {
	audit *auditLog
	now   func() time.Time
	ttl   time.Duration

	mu      sync.Mutex
	items   map[string]*request
	changed chan struct{} // closed and replaced on every change, to wake long polls
}

func newQueue(audit *auditLog, now func() time.Time) *queue {
	return &queue{audit: audit, now: now, ttl: requestTTL, items: map[string]*request{}, changed: make(chan struct{})}
}

func (q *queue) notify() { // with mu held
	close(q.changed)
	q.changed = make(chan struct{})
}

func (q *queue) refresh(ctx context.Context, now time.Time) { // with mu held
	for id, r := range q.items {
		if (r.status == "pending" || r.status == "approved" || r.status == "delivering") && !now.Before(r.expires) {
			r.status, r.ciphertext, r.finished = "expired", nil, now
			q.audit.record(ctx, "request_expired", merge(fields{"id": r.id}, r.subject()))
			q.notify()
		}
		if !r.finished.IsZero() && now.Sub(r.finished) > purgeAfter {
			delete(q.items, id)
		}
	}
}

func errNoRequest() error { return apiErr(http.StatusNotFound, "not_found", "no such request") }

func (q *queue) lookup(ctx context.Context, id string) (*request, error) { // with mu held
	q.refresh(ctx, q.now())
	r, ok := q.items[id]
	if !ok {
		return nil, errNoRequest()
	}
	return r, nil
}

func (q *queue) pending(ctx context.Context, id string) (*request, error) { // with mu held
	r, err := q.lookup(ctx, id)
	if err == nil && r.status != "pending" {
		err = apiErr(http.StatusConflict, "not_pending", "request is already %s", r.visibleStatus())
	}
	return r, err
}

func (q *queue) create(ctx context.Context, r *request) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.now()
	q.refresh(ctx, now)
	n := 0
	for _, x := range q.items {
		if x.status == "pending" {
			n++
		}
	}
	if n >= maxPending {
		return apiErr(http.StatusTooManyRequests, "too_many_pending", "too many pending requests")
	}
	r.id = protocol.B64(randomBytes(16))
	r.created, r.expires, r.status = now, now.Add(q.ttl), "pending"
	// Audit first: if the record cannot be written, the request does not exist.
	if err := q.audit.write(ctx, "request_created", merge(r.subject(), fields{
		"id": r.id, "command": r.command, "pubkey_sha256": r.pubkeySHA256(), "expires_at": isoTime(r.expires),
	})); err != nil {
		return err
	}
	q.items[r.id] = r
	return nil
}

// get returns a copy of the request, for reading outside the lock.
func (q *queue) get(ctx context.Context, id string) (request, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	r, err := q.lookup(ctx, id)
	if err != nil {
		return request{}, err
	}
	return *r, nil
}

func (q *queue) views(ctx context.Context) []map[string]any {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.now()
	q.refresh(ctx, now)
	out := []map[string]any{}
	for _, r := range q.items {
		if r.status == "pending" {
			out = append(out, r.view(now))
		}
	}
	return out
}

func (q *queue) view(r request) map[string]any { return r.view(q.now()) }

func (q *queue) approve(ctx context.Context, id string, ciphertext []byte, audit fields) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	r, err := q.pending(ctx, id)
	if err != nil {
		return err
	}
	// Audit first: an approval that cannot be recorded does not happen.
	if err := q.audit.write(ctx, "request_approved", merge(merge(r.subject(), audit), fields{
		"id": r.id, "command": r.command, "pubkey_sha256": r.pubkeySHA256(),
	})); err != nil {
		return err
	}
	r.status, r.ciphertext = "approved", ciphertext
	q.notify()
	return nil
}

func (q *queue) deny(ctx context.Context, id string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	r, err := q.pending(ctx, id)
	if err != nil {
		return err
	}
	if err := q.audit.write(ctx, "request_denied", merge(fields{"id": r.id}, r.subject())); err != nil {
		return err
	}
	r.status, r.finished = "denied", q.now()
	q.notify()
	return nil
}

// take waits up to wait for a decision. An approved request moves to "delivering": the caller must
// call settle with whether the response carrying the ciphertext was sent.
func (q *queue) take(ctx context.Context, id string, wait time.Duration) (map[string]any, error) {
	deadline := q.now().Add(wait)
	for {
		q.mu.Lock()
		r, err := q.lookup(ctx, id)
		if err != nil {
			q.mu.Unlock()
			return nil, err
		}
		switch r.status {
		case "consumed":
			q.mu.Unlock()
			return nil, apiErr(http.StatusGone, "consumed", "the ciphertext was already delivered")
		case "approved":
			r.status = "delivering"
			ct := r.ciphertext
			q.mu.Unlock()
			return map[string]any{"status": "approved", "ciphertext": protocol.B64(ct)}, nil
		case "denied", "expired":
			q.mu.Unlock()
			return map[string]any{"status": r.status}, nil
		}
		// pending, or another poll is delivering it
		until := deadline
		if r.expires.Before(until) {
			until = r.expires
		}
		remaining := until.Sub(q.now())
		changed := q.changed
		q.mu.Unlock()
		if remaining <= 0 {
			return map[string]any{"status": "pending"}, nil
		}
		select {
		case <-changed:
		case <-time.After(remaining):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// settle ends a delivery: the ciphertext is dropped only once it was sent; otherwise the request is
// approved again and can be collected again.
func (q *queue) settle(ctx context.Context, id string, delivered bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	r, ok := q.items[id]
	if !ok || r.status != "delivering" {
		return
	}
	if delivered {
		r.status, r.ciphertext, r.finished = "consumed", nil, q.now()
		q.audit.record(ctx, "request_delivered", merge(fields{"id": r.id}, r.subject()))
	} else {
		r.status = "approved"
	}
	q.notify()
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand.Read never fails on supported platforms
	return b
}

// nonces are single-use, bound to an operation, and self-authenticating (random || expiry || HMAC), so
// issuing them stores nothing and a flood of requests cannot evict one the approver is about to use.
// Only consumed nonces are remembered, until they expire.
type nonces struct {
	key []byte
	now func() time.Time
	mu  sync.Mutex
	// used maps a consumed nonce to its expiry.
	used map[string]time.Time
}

func newNonces(now func() time.Time) *nonces {
	return &nonces{key: randomBytes(32), now: now, used: map[string]time.Time{}}
}

func (n *nonces) mac(op string, body []byte) []byte {
	m := hmac.New(sha256.New, n.key)
	m.Write([]byte(op))
	m.Write([]byte{0})
	m.Write(body)
	return m.Sum(nil)[:16]
}

func (n *nonces) issue(op string) []byte {
	body := randomBytes(16)
	body = binary.BigEndian.AppendUint64(body, uint64(n.now().Add(nonceTTL).Unix())) //nolint:gosec // a positive Unix time
	return append(body, n.mac(op, body)...)
}

func (n *nonces) consume(nonce []byte, op string) bool {
	if len(nonce) != 40 {
		return false
	}
	body, tag := nonce[:24], nonce[24:]
	expires := time.Unix(int64(binary.BigEndian.Uint64(body[16:])), 0) //nolint:gosec // checked by the HMAC below
	now := n.now()
	if !hmac.Equal(tag, n.mac(op, body)) || !expires.After(now) {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, exp := range n.used {
		if !exp.After(now) {
			delete(n.used, k)
		}
	}
	if _, seen := n.used[string(nonce)]; seen {
		return false
	}
	n.used[string(nonce)] = expires
	return true
}
