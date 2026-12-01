// Package client talks to the requester door of a self-hosted offchat server: it lists the vault's
// secrets, creates requests for a stored secret or a typed answer, and collects the result once.
//
// Every request uses a fresh RSA key pair that never leaves this process; the private key is dropped
// after the first successful decryption.
package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/get-offchat/offchat/internal/protocol"
)

// maxWait is the server's long-poll limit.
const maxWait = 30 * time.Second

// Errors that end a request without a secret.
var (
	ErrDenied  = errors.New("the approver denied the request")
	ErrExpired = errors.New("the request expired")
	ErrTimeout = errors.New("no decision in time")
)

// APIError is an error answer from the server. Code is stable (protocol/README.md).
type APIError struct {
	Status  int
	Code    string `json:"error"`
	Message string `json:"message"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%s: %s (HTTP %d)", e.Code, e.Message, e.Status)
}

// Client is a connection to a requester door.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// New returns a client for the requester door at base, sending token if it is not empty. Loopback
// traffic never goes through a proxy from the environment.
func New(base, token string) *Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if isLoopback(base) {
		transport.Proxy = nil
	}
	return &Client{base: strings.TrimRight(base, "/"), token: token, http: &http.Client{Transport: transport}}
}

func isLoopback(base string) bool {
	u, err := url.Parse(base)
	if err != nil {
		return false
	}
	if u.Hostname() == "localhost" {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}

// Secret is what the vault holds under a name. It never includes the secret itself.
type Secret struct {
	Name      string `json:"name"`
	Site      string `json:"site"`
	Account   string `json:"account"`
	UpdatedAt string `json:"updated_at"`
}

// ListSecrets returns the vault's items. It is also a cheap check of the URL and the token.
func (c *Client) ListSecrets(ctx context.Context) ([]Secret, error) {
	var body struct{ Secrets []Secret }
	err := c.call(ctx, http.MethodGet, "/secrets", nil, &body, 10*time.Second)
	return body.Secrets, err
}

// Question is a value the approver types (kind "ask").
type Question struct {
	Name, Prompt, Input string
}

// Request asks for the stored secret to be used for exactly command.
func (c *Client) Request(ctx context.Context, secret, command string, keyBits int) (*Pending, error) {
	return c.create(ctx, map[string]string{"secret": secret, "command": command}, keyBits,
		func(id string, der []byte) []byte { return protocol.OAEPLabel(id, command, der) })
}

// Ask asks the approver to type a value for exactly command. Nothing is stored in the vault.
func (c *Client) Ask(ctx context.Context, q Question, command string, keyBits int) (*Pending, error) {
	fields := map[string]string{"kind": "ask", "name": q.Name, "prompt": q.Prompt, "input": q.Input, "command": command}
	return c.create(ctx, fields, keyBits,
		func(id string, der []byte) []byte { return protocol.AskOAEPLabel(id, q.Name, q.Prompt, command, der) })
}

func (c *Client) create(ctx context.Context, fields map[string]string, keyBits int, label func(string, []byte) []byte) (*Pending, error) {
	key, err := rsa.GenerateKey(rand.Reader, keyBits)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	body := map[string]string{"pubkey": protocol.B64(der)}
	for k, v := range fields {
		body[k] = v
	}
	var created struct {
		ID         string `json:"id"`
		ApproveURL string `json:"approve_url"`
		ExpiresAt  string `json:"expires_at"`
	}
	if err := c.call(ctx, http.MethodPost, "/requests", body, &created, 10*time.Second); err != nil {
		return nil, err
	}
	if !protocol.RequestIDRE.MatchString(created.ID) {
		return nil, errors.New("the server returned a malformed request id")
	}
	return &Pending{ID: created.ID, ApproveURL: created.ApproveURL, ExpiresAt: created.ExpiresAt,
		client: c, key: key, label: label(created.ID, der)}, nil
}

// Pending is a created request. The one-time private key stays inside.
type Pending struct {
	ID         string
	ApproveURL string
	ExpiresAt  string

	client *Client
	key    *rsa.PrivateKey
	label  []byte
}

// Wait polls until the request is decided or timeout passes, and returns the secret.
func (p *Pending) Wait(ctx context.Context, timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, ErrTimeout
		}
		wait := min(maxWait, max(time.Second, remaining)).Truncate(time.Second)
		var result struct {
			Status     string `json:"status"`
			Ciphertext string `json:"ciphertext"`
		}
		path := "/requests/" + p.ID + "?wait=" + strconv.Itoa(int(wait.Seconds()))
		if err := p.client.call(ctx, http.MethodGet, path, nil, &result, wait+10*time.Second); err != nil {
			return nil, err
		}
		switch result.Status {
		case "approved":
			ct, err := protocol.UnB64(result.Ciphertext)
			if err != nil {
				return nil, err
			}
			return p.Decrypt(ct)
		case "denied":
			return nil, ErrDenied
		case "expired":
			return nil, ErrExpired
		}
	}
}

// Decrypt opens the ciphertext with the one-time key, then drops the key.
func (p *Pending) Decrypt(ciphertext []byte) ([]byte, error) {
	if p.key == nil {
		return nil, errors.New("this request's one-time key was already used")
	}
	plaintext, err := rsa.DecryptOAEP(sha256.New(), nil, p.key, ciphertext, p.label)
	if err != nil {
		return nil, fmt.Errorf("cannot decrypt the answer for this request and command: %w", err)
	}
	p.key = nil
	return plaintext, nil
}

func (c *Client) call(ctx context.Context, method, path string, body, out any, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var reader io.Reader = http.NoBody
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach the offchat server at %s: %w", c.base, err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 300 {
		e := &APIError{Status: res.StatusCode, Code: "http_error", Message: res.Status}
		_ = json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(e)
		return e
	}
	return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(out)
}
