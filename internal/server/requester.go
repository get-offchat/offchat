package server

import (
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/get-offchat/offchat/internal/protocol"
)

// The requester door: the public requester API (protocol/README.md, docs/openapi/requester.yaml).

var loopbackHosts = []string{"127.0.0.1", "localhost", "::1"}

func (a *App) requesterRoutes() []route {
	return []route{
		{http.MethodGet, exact(`/secrets`), a.listSecrets},
		{http.MethodPost, exact(`/requests`), a.createRequest},
		{http.MethodGet, exact(`/requests/([^/]+)`), a.collect},
	}
}

func (a *App) requesterHandler() http.Handler {
	routes := a.requesterRoutes()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		securityHeaders(w.Header())
		if err := a.checkRequester(r); err != nil {
			writeError(w, err)
			return
		}
		if err := dispatch(routes, w, r); err != nil {
			writeError(w, err)
		}
	})
}

func (a *App) checkRequester(r *http.Request) error {
	// Blocks DNS rebinding: a browser tricked into calling this door sends the attacker's host name.
	if host := hostName(r.Host); !slices.Contains(loopbackHosts, host) && !slices.Contains(a.cfg.RequesterHosts, host) {
		return apiErr(http.StatusMisdirectedRequest, "bad_host", "this host name is not accepted by the requester door")
	}
	// Keeps strangers from filling the approver's screen with requests. It does not protect secrets:
	// nothing is released without a passkey approval.
	if a.token == "" {
		return nil
	}
	given, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if subtle.ConstantTimeCompare([]byte(given), []byte(a.token)) != 1 {
		return apiErr(http.StatusUnauthorized, "unauthorized", "missing or wrong requester token")
	}
	return nil
}

func (a *App) listSecrets(w http.ResponseWriter, r *http.Request, _ []string) error {
	doc, err := a.vault.requireInitialized(r.Context())
	if err != nil {
		return err
	}
	names := make([]string, 0, len(doc.Items))
	for n := range doc.Items {
		names = append(names, n)
	}
	slices.Sort(names)
	out := make([]map[string]string, 0, len(names))
	for _, n := range names {
		it := doc.Items[n]
		out = append(out, map[string]string{"name": n, "site": it.Site, "account": it.Account, "updated_at": it.UpdatedAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"secrets": out})
	return nil
}

func (a *App) createRequest(w http.ResponseWriter, r *http.Request, _ []string) error {
	ctx := r.Context()
	body, err := readObject(w, r)
	if err != nil {
		return err
	}
	kindRaw, err := body.strOr("kind", "secret")
	if err != nil {
		return err
	}
	kind, err := requireChoice(kindRaw, "kind", "secret", "ask")
	if err != nil {
		return err
	}
	command, err := body.str("command")
	if err != nil {
		return apiErr(http.StatusBadRequest, "invalid_command", "command must be a string")
	}
	if err := protocol.ValidateCommand(command); err != nil {
		return apiErr(http.StatusBadRequest, "invalid_command", "%s", err)
	}
	req := &request{kind: kind, command: command}
	var doc *Document
	if kind == "ask" {
		if req.name, err = nameField(body, "name"); err != nil {
			return err
		}
		if req.prompt, err = body.str("prompt"); err != nil {
			return apiErr(http.StatusBadRequest, "invalid_prompt", "prompt must be a string")
		}
		if err := protocol.ValidatePrompt(req.prompt); err != nil {
			return apiErr(http.StatusBadRequest, "invalid_prompt", "%s", err)
		}
		input, err := body.strOr("input", "text")
		if err != nil {
			return err
		}
		if req.input, err = requireChoice(input, "input", "text", "digits"); err != nil {
			return err
		}
		// Nothing is stored for a question, so the vault need not exist: the approval page offers
		// first-time setup, since answers are signed with a passkey.
		if doc, err = a.vault.snapshot(ctx); err != nil {
			return err
		}
	} else {
		if req.name, err = nameField(body, "secret"); err != nil {
			return err
		}
		if doc, err = a.vault.requireInitialized(ctx); err != nil {
			return err
		}
		if _, ok := doc.Items[req.name]; !ok {
			return apiErr(http.StatusNotFound, "unknown_secret", "no vault item with that name")
		}
	}
	if req.pubkeyDER, req.keyBytes, err = parseRequesterKey(body); err != nil {
		return err
	}
	if err := a.checkCommand(ctx, doc, kind, req.name, command); err != nil {
		return err
	}
	if err := a.queue.create(ctx, req); err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, map[string]string{
		"id": req.id, "approve_url": a.cfg.Origin + "/approve?id=" + req.id, "expires_at": isoTime(req.expires),
	})
	return nil
}

func nameField(body object, field string) (string, error) {
	s, err := body.str(field)
	if err != nil {
		return "", apiErr(http.StatusBadRequest, "invalid_secret_name", "%s must be a string", field)
	}
	return requireName(s, field)
}

// parseRequesterKey accepts an RSA SPKI key of 2048-4096 bits (a multiple of 8) with exponent 65537.
func parseRequesterKey(body object) ([]byte, int, error) {
	s, err := body.str("pubkey")
	if err != nil {
		return nil, 0, apiErr(http.StatusBadRequest, "invalid_pubkey", "pubkey must be a base64url string")
	}
	der, err := protocol.UnB64(s)
	if err != nil {
		return nil, 0, apiErr(http.StatusBadRequest, "invalid_pubkey", "pubkey must be base64url")
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, 0, apiErr(http.StatusBadRequest, "invalid_pubkey", "pubkey is not a SPKI DER public key")
	}
	rk, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, 0, apiErr(http.StatusBadRequest, "invalid_pubkey", "pubkey is not an RSA key")
	}
	bits := rk.N.BitLen()
	switch {
	case bits < protocol.MinRSABits:
		return nil, 0, apiErr(http.StatusBadRequest, "key_too_small", "RSA key must be at least %d bits", protocol.MinRSABits)
	case bits > protocol.MaxRSABits || bits%8 != 0:
		return nil, 0, apiErr(http.StatusBadRequest, "invalid_pubkey", "RSA key must be at most %d bits and a multiple of 8", protocol.MaxRSABits)
	case rk.E != 65537:
		return nil, 0, apiErr(http.StatusBadRequest, "invalid_pubkey", "RSA public exponent must be 65537")
	}
	return der, bits / 8, nil
}

func (a *App) collect(w http.ResponseWriter, r *http.Request, params []string) error {
	id, err := requireRequestID(params[0])
	if err != nil {
		return err
	}
	waitRaw := r.URL.Query()["wait"]
	wait := 0
	if len(waitRaw) > 1 {
		return apiErr(http.StatusBadRequest, "bad_request", "wait must be given once")
	}
	if len(waitRaw) == 1 {
		if wait, err = strconv.Atoi(waitRaw[0]); err != nil || wait < 0 || wait > maxWaitSeconds || len(waitRaw[0]) > 2 {
			return apiErr(http.StatusBadRequest, "bad_request", "wait must be an integer from 0 to %d", maxWaitSeconds)
		}
	}
	result, err := a.queue.take(r.Context(), id, time.Duration(wait)*time.Second)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, result)
	if result["status"] == "approved" {
		// The ciphertext is dropped only if the response carrying it was written out.
		a.queue.settle(r.Context(), id, http.NewResponseController(w).Flush() == nil)
	}
	return nil
}

// hostName is the host part of a Host header, lower-cased, without port or IPv6 brackets.
func hostName(host string) string {
	if strings.HasPrefix(host, "[") {
		if end := strings.Index(host, "]"); end > 0 {
			return strings.ToLower(host[1:end])
		}
	}
	if h, _, ok := strings.Cut(host, ":"); ok {
		host = h
	}
	return strings.ToLower(host)
}
