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
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/get-offchat/offchat/internal/protocol"
)

// View is the part of a question's view that an answering client needs.
type View struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Prompt  string `json:"prompt"`
	Input   string `json:"input"`
	Command string `json:"command"`
	Pubkey  string `json:"pubkey"`
	Status  string `json:"status"`
}

var httpClient = &http.Client{Timeout: 10 * time.Second}

// Fetch loads the question that p points to, checking it like the page does.
func Fetch(ctx context.Context, p Pending) (View, error) {
	var v View
	if err := apiCall(ctx, http.MethodGet, p, "requests/"+p.ID, nil, &v); err != nil {
		return v, err
	}
	if v.ID != p.ID {
		return v, errors.New("the answer server returned another request")
	}
	if err := (Question{Name: v.Name, Prompt: v.Prompt, Input: v.Input, Command: v.Command}).Validate(); err != nil {
		return v, fmt.Errorf("refusing a malformed question: %w", err)
	}
	return v, nil
}

// Answer encrypts answer for v (as the page does) and sends it.
func Answer(ctx context.Context, p Pending, v View, answer []byte) error {
	der, err := protocol.UnB64(v.Pubkey)
	if err != nil {
		return err
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return err
	}
	pub, ok := key.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() < protocol.MinRSABits || pub.N.BitLen() > protocol.MaxRSABits || pub.E != 65537 {
		return errors.New("the requester key is not an acceptable RSA key")
	}
	if limit := min(protocol.MaxAnswerBytes, protocol.MaxOAEPPlaintext(pub.Size())); len(answer) == 0 || len(answer) > limit {
		return fmt.Errorf("the answer must be 1-%d bytes", limit)
	}
	label := protocol.AskOAEPLabel(v.ID, v.Name, v.Prompt, v.Command, der)
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, answer, label)
	if err != nil {
		return err
	}
	return apiCall(ctx, http.MethodPost, p, "requests/"+v.ID+"/approve", map[string]string{"ciphertext": protocol.B64(ct)}, nil)
}

// Deny refuses the question.
func Deny(ctx context.Context, p Pending) error {
	return apiCall(ctx, http.MethodPost, p, "requests/"+p.ID+"/deny", map[string]string{}, nil)
}

// APIError is an error answer from an answer server or a self-hosted server.
type APIError struct {
	Status  int
	Code    string `json:"error"`
	Message string `json:"message"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%s: %s (HTTP %d)", e.Code, e.Message, e.Status)
}

func apiCall(ctx context.Context, method string, p Pending, path string, body, out any) error {
	var reader io.Reader = http.NoBody
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.URL+"/api/"+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+p.Token)
	res, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 300 {
		apiErr := &APIError{Status: res.StatusCode}
		_ = json.NewDecoder(res.Body).Decode(apiErr)
		return apiErr
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(res.Body).Decode(out)
}
