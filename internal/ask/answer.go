package ask

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/get-offchat/offchat/internal/httpapi"
	"github.com/get-offchat/offchat/internal/protocol"
)

var httpClient = &http.Client{Timeout: 10 * time.Second}

func api(p Pending) *httpapi.Client {
	return &httpapi.Client{Base: p.URL + "/api", Token: p.Token, HTTP: httpClient}
}

// Fetch loads the question that p points to, checking it like the page does.
func Fetch(ctx context.Context, p Pending) (protocol.RequestView, error) {
	var v protocol.RequestView
	if err := api(p).Do(ctx, http.MethodGet, "/requests/"+p.ID, nil, &v); err != nil {
		return v, err
	}
	if v.ID != p.ID || v.Kind != "ask" {
		return v, errors.New("the answer server returned another request")
	}
	if err := (protocol.Question{Name: v.Name, Prompt: v.Prompt, Input: v.Input, Command: v.Command}).Validate(); err != nil {
		return v, fmt.Errorf("refusing a malformed question: %w", err)
	}
	return v, nil
}

// Answer encrypts answer for v (as the page does) and sends it.
func Answer(ctx context.Context, p Pending, v protocol.RequestView, answer []byte) error {
	der, err := protocol.UnB64(v.Pubkey)
	if err != nil {
		return err
	}
	pub, err := protocol.ParseRequesterKey(der)
	if err != nil {
		return fmt.Errorf("the requester key is not acceptable: %w", err)
	}
	if limit := min(protocol.MaxAnswerBytes, protocol.MaxOAEPPlaintext(pub.Size())); len(answer) == 0 || len(answer) > limit {
		return fmt.Errorf("the answer must be 1-%d bytes", limit)
	}
	label := protocol.AskOAEPLabel(v.ID, v.Name, v.Prompt, v.Command, der)
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, answer, label)
	if err != nil {
		return err
	}
	return api(p).Do(ctx, http.MethodPost, "/requests/"+v.ID+"/approve", map[string]string{"ciphertext": protocol.B64(ct)}, nil)
}

// Deny refuses the question.
func Deny(ctx context.Context, p Pending) error {
	return api(p).Do(ctx, http.MethodPost, "/requests/"+p.ID+"/deny", map[string]string{}, nil)
}
