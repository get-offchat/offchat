package server

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/get-offchat/offchat/internal/httpapi"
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
		httpapi.SecurityHeaders(w.Header())
		if err := a.checkRequester(r); err != nil {
			httpapi.WriteError(w, err)
			return
		}
		if err := dispatch(routes, w, r); err != nil {
			httpapi.WriteError(w, err)
		}
	})
}

func (a *App) checkRequester(r *http.Request) error {
	// Blocks DNS rebinding: a browser tricked into calling this door sends the attacker's host name.
	if host := hostName(r.Host); !slices.Contains(loopbackHosts, host) && !slices.Contains(a.cfg.RequesterHosts, host) {
		return httpapi.Errorf(http.StatusMisdirectedRequest, "bad_host", "this host name is not accepted by the requester door")
	}
	// Keeps strangers from filling the approver's screen with requests. It does not protect secrets:
	// nothing is released without a passkey approval.
	if a.token == "" {
		return nil
	}
	given, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if subtle.ConstantTimeCompare([]byte(given), []byte(a.token)) != 1 {
		return httpapi.Errorf(http.StatusUnauthorized, "unauthorized", "missing or wrong requester token")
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
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"secrets": out})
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
		return httpapi.Errorf(http.StatusBadRequest, "invalid_command", "command must be a string")
	}
	if err := protocol.ValidateCommand(command); err != nil {
		return httpapi.Errorf(http.StatusBadRequest, "invalid_command", "%s", err)
	}
	req := &request{kind: kind, command: command}
	var doc *Document
	if kind == "ask" {
		if req.name, err = nameField(body, "name"); err != nil {
			return err
		}
		if req.prompt, err = body.str("prompt"); err != nil {
			return httpapi.Errorf(http.StatusBadRequest, "invalid_prompt", "prompt must be a string")
		}
		if err := protocol.ValidatePrompt(req.prompt); err != nil {
			return httpapi.Errorf(http.StatusBadRequest, "invalid_prompt", "%s", err)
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
			return httpapi.Errorf(http.StatusNotFound, "unknown_secret", "no vault item with that name")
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
	httpapi.WriteJSON(w, http.StatusCreated, map[string]string{
		"id": req.id, "approve_url": a.cfg.Origin + "/approve?id=" + req.id, "expires_at": protocol.ISOTime(req.expires),
	})
	return nil
}

func nameField(body object, field string) (string, error) {
	s, err := body.str(field)
	if err != nil {
		return "", httpapi.Errorf(http.StatusBadRequest, "invalid_secret_name", "%s must be a string", field)
	}
	return requireName(s, field)
}

// parseRequesterKey reads the pubkey field (protocol.ParseRequesterKey) and returns its DER and size in bytes.
func parseRequesterKey(body object) ([]byte, int, error) {
	der, err := body.b64("pubkey")
	if err != nil {
		return nil, 0, httpapi.Errorf(http.StatusBadRequest, "invalid_pubkey", "pubkey must be a base64url string")
	}
	pub, err := protocol.ParseRequesterKey(der)
	if errors.Is(err, protocol.ErrKeyTooSmall) {
		return nil, 0, httpapi.Errorf(http.StatusBadRequest, "key_too_small", "%v", err)
	} else if err != nil {
		return nil, 0, httpapi.Errorf(http.StatusBadRequest, "invalid_pubkey", "%v", err)
	}
	return der, pub.Size(), nil
}

func (a *App) collect(w http.ResponseWriter, r *http.Request, params []string) error {
	id, err := requireRequestID(params[0])
	if err != nil {
		return err
	}
	waitRaw := r.URL.Query()["wait"]
	wait := 0
	if len(waitRaw) > 1 {
		return httpapi.Errorf(http.StatusBadRequest, "bad_request", "wait must be given once")
	}
	if len(waitRaw) == 1 {
		if wait, err = strconv.Atoi(waitRaw[0]); err != nil || wait < 0 || wait > maxWaitSeconds || len(waitRaw[0]) > 2 {
			return httpapi.Errorf(http.StatusBadRequest, "bad_request", "wait must be an integer from 0 to %d", maxWaitSeconds)
		}
	}
	result, err := a.queue.take(r.Context(), id, time.Duration(wait)*time.Second)
	if err != nil {
		return err
	}
	httpapi.WriteJSON(w, http.StatusOK, result)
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
