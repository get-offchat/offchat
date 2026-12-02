// Package client talks to the requester door of a self-hosted offchat server: it lists the vault's
// secrets, creates requests for a stored secret or a typed answer, and collects the result once.
//
// Every request uses a fresh RSA key pair that never leaves this process; the private key is dropped
// after the first successful decryption.
package client

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/get-offchat/offchat/internal/httpapi"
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

// Client is a connection to a requester door.
type Client struct {
	api *httpapi.Client
}

// New returns a client for the requester door at base, sending token if it is not empty. Loopback
// traffic never goes through a proxy from the environment.
func New(base, token string) *Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if isLoopback(base) {
		transport.Proxy = nil
	}
	return &Client{api: &httpapi.Client{Base: strings.TrimRight(base, "/"), Token: token, HTTP: &http.Client{Transport: transport}}}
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

// Request asks for the stored secret to be used for exactly command.
func (c *Client) Request(ctx context.Context, secret, command string, keyBits int) (*Pending, error) {
	return c.create(ctx, map[string]string{"secret": secret, "command": command}, keyBits,
		func(id string, der []byte) []byte { return protocol.OAEPLabel(id, command, der) })
}

// Ask asks the approver to type a value for exactly q.Command. Nothing is stored in the vault.
func (c *Client) Ask(ctx context.Context, q protocol.Question, keyBits int) (*Pending, error) {
	fields := map[string]string{"kind": "ask", "name": q.Name, "prompt": q.Prompt, "input": q.Input, "command": q.Command}
	return c.create(ctx, fields, keyBits,
		func(id string, der []byte) []byte { return protocol.AskOAEPLabel(id, q.Name, q.Prompt, q.Command, der) })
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

// call sends one API call with its own timeout. Error answers come back as *httpapi.Error.
func (c *Client) call(ctx context.Context, method, path string, body, out any, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return c.api.Do(ctx, method, path, body, out)
}
