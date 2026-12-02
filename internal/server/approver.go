package server

import (
	"context"
	"encoding/json"
	"io/fs"
	"maps"
	"mime"
	"net/http"
	"path"
	"slices"
	"strings"

	"github.com/get-offchat/offchat/internal/httpapi"
	"github.com/get-offchat/offchat/internal/protocol"
	"github.com/get-offchat/offchat/web"
)

// The approver door: the approval page and its API (docs/openapi/approver.yaml).
//
// Assume anyone who can reach this door can call it. Every call that changes the vault therefore needs
// a signature by a registered passkey (with user verification) over a challenge that binds a single-use
// nonce and the content of the operation. Approvals and denials are audited before they take effect;
// vault changes right after they are saved.

var nonceOps = []string{"setup", "add-credential", "put-item", "delete-item", "delete-credential", "set-policy", "delete-policy"}

const (
	minItemCT, maxItemCT = 17, 1024 + 16 // at least 1 byte of secret plus the 16-byte GCM tag
	maxLabel             = 64
)

func (a *App) approverRoutes() []route {
	return []route{
		{http.MethodGet, exact(`/api/state`), a.state},
		{http.MethodPost, exact(`/api/nonce`), a.nonce},
		{http.MethodPost, exact(`/api/setup`), a.setup},
		{http.MethodGet, exact(`/api/requests/([^/]+)`), a.getRequest},
		{http.MethodPost, exact(`/api/requests/([^/]+)/approve`), a.approve},
		{http.MethodPost, exact(`/api/requests/([^/]+)/deny`), a.deny},
		{http.MethodPost, exact(`/api/items`), a.putItem},
		{http.MethodPost, exact(`/api/items/([^/]+)/delete`), a.deleteItem},
		{http.MethodPost, exact(`/api/credentials`), a.addCredential},
		{http.MethodPost, exact(`/api/credentials/([^/]+)/delete`), a.deleteCredential},
		{http.MethodPost, exact(`/api/policies`), a.setPolicy},
		{http.MethodPost, exact(`/api/policies/delete`), a.deletePolicy},
		{http.MethodGet, exact(`/(.*)`), a.static},
	}
}

func (a *App) approverHandler() http.Handler {
	routes := a.approverRoutes()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpapi.SecurityHeaders(w.Header())
		// CSRF defence in depth. The passkey signature is the real gate for changes.
		if r.Method == http.MethodPost && r.Header.Get("Origin") != a.cfg.Origin {
			httpapi.WriteError(w, httpapi.Errorf(http.StatusForbidden, "bad_origin", "origin not allowed"))
			return
		}
		if err := dispatch(routes, w, r); err != nil {
			httpapi.WriteError(w, err)
		}
	})
}

// static serves the page from the embedded files (an allow-list: nothing else is reachable).
func (a *App) static(w http.ResponseWriter, _ *http.Request, params []string) error {
	name := params[0]
	switch {
	case name == "":
		name = "index.html"
	case name == "approve":
		name = "approve.html"
	case strings.HasPrefix(name, "api/"), strings.HasPrefix(name, "test/"), strings.HasSuffix(name, ".go"):
		return httpapi.Errorf(http.StatusNotFound, "not_found", "not found")
	}
	body, err := fs.ReadFile(web.FS, path.Clean(name))
	if err != nil {
		return httpapi.Errorf(http.StatusNotFound, "not_found", "not found")
	}
	w.Header().Set("Content-Type", mime.TypeByExtension(path.Ext(name)))
	_, _ = w.Write(body) //nolint:gosec // G705: embedded static files, not request data
	return nil
}

// ---- reads ----

func (a *App) state(w http.ResponseWriter, r *http.Request, _ []string) error {
	doc, err := a.vault.snapshot(r.Context())
	if err != nil {
		return err
	}
	creds := []map[string]any{}
	items := []map[string]string{}
	if doc != nil {
		for _, c := range doc.Credentials {
			creds = append(creds, map[string]any{"id": c.ID, "name": c.Name, "created_at": c.CreatedAt, "wrapped_master_key": c.WrappedMasterKey})
		}
		for _, n := range slices.Sorted(maps.Keys(doc.Items)) {
			it := doc.Items[n]
			items = append(items, map[string]string{"name": n, "site": it.Site, "account": it.Account, "updated_at": it.UpdatedAt})
		}
	}
	// The list shows what each request is for; the page loads a request's key and status when opened.
	type summary struct {
		ID        string `json:"id"`
		Kind      string `json:"kind"`
		Secret    string `json:"secret,omitempty"`
		Name      string `json:"name,omitempty"`
		Prompt    string `json:"prompt,omitempty"`
		Command   string `json:"command"`
		ExpiresAt string `json:"expires_at"`
		ExpiresIn int    `json:"expires_in"`
	}
	pending := []summary{}
	for _, v := range a.queue.views(r.Context()) { //nolint:gocritic // rangeValCopy: a short list, once per page load
		pending = append(pending, summary{v.ID, v.Kind, v.Secret, v.Name, v.Prompt, v.Command, v.ExpiresAt, v.ExpiresIn})
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{
		"mode": "server", "initialized": doc != nil, "rp_id": a.cfg.RPID,
		"credentials": creds, "items": items, "pending": pending, "policies": doc.policyList(),
	})
	return nil
}

func (a *App) nonce(w http.ResponseWriter, r *http.Request, _ []string) error {
	body, err := readObject(w, r)
	if err != nil {
		return err
	}
	op, err := body.str("op")
	if err != nil || !slices.Contains(nonceOps, op) {
		return httpapi.Errorf(http.StatusBadRequest, "bad_request", "unknown op")
	}
	doc, err := a.vault.snapshot(r.Context())
	if err != nil {
		return err
	}
	if op == "setup" && doc != nil {
		return httpapi.Errorf(http.StatusConflict, "already_initialized", "the vault already exists")
	}
	if op != "setup" && doc == nil {
		return errNotInitialized()
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]string{"nonce": protocol.B64(a.nonces.issue(op))})
	return nil
}

func (a *App) getRequest(w http.ResponseWriter, r *http.Request, params []string) error {
	id, err := requireRequestID(params[0])
	if err != nil {
		return err
	}
	req, err := a.queue.get(r.Context(), id)
	if err != nil {
		return err
	}
	doc, err := a.vault.snapshot(r.Context())
	if err != nil {
		return err
	}
	view := a.queue.view(req)
	if it, ok := doc.item(req.kind, req.name); ok {
		view.Item = &protocol.ItemView{Name: req.name, Site: it.Site, Account: it.Account, IV: it.IV, CT: it.CT}
	}
	if p, ok := doc.policy(req.kind, req.name); ok {
		view.Policy = &protocol.PolicyView{Mode: p.Mode, Commands: p.Commands}
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
	return nil
}

func (d *Document) item(kind, name string) (Item, bool) {
	if d == nil || kind != "secret" {
		return Item{}, false
	}
	it, ok := d.Items[name]
	return it, ok
}

// ---- approve / deny ----

func (a *App) approve(w http.ResponseWriter, r *http.Request, params []string) error {
	ctx := r.Context()
	id, err := requireRequestID(params[0])
	if err != nil {
		return err
	}
	body, err := readObject(w, r)
	if err != nil {
		return err
	}
	req, err := a.queue.get(ctx, id)
	if err != nil {
		return err
	}
	if req.status != "pending" { // cheap early exit before verifying a signature
		return httpapi.Errorf(http.StatusConflict, "not_pending", "request is already %s", req.visibleStatus())
	}
	ciphertext, err := body.b64("ciphertext")
	if err != nil {
		return err
	}
	if len(ciphertext) != req.keyBytes {
		return httpapi.Errorf(http.StatusBadRequest, "bad_request", "ciphertext length does not match the requester key")
	}
	doc, err := a.vault.requireInitialized(ctx)
	if err != nil {
		return err
	}
	// Also for requests made before a strict list was set (or while it only warned).
	if err := a.checkCommand(ctx, doc, req.kind, req.name, req.command); err != nil {
		return err
	}
	challenge := req.approveChallenge(ciphertext)
	var allow *Policy
	if body.has("allow") {
		// "Also allow this command": the same signature covers the set-policy operation.
		if allow, challenge, err = a.allowField(body, &req, challenge); err != nil {
			return err
		}
	}
	audit, s, err := a.assert(doc, body, challenge)
	if err != nil {
		return err
	}
	if err := a.vault.recordSignature(ctx, s); err != nil {
		return err
	}
	if err := a.queue.approve(ctx, req.id, ciphertext, audit); err != nil {
		return err
	}
	result := map[string]string{"status": "approved"}
	if allow != nil {
		// The approval stands even if the list cannot be saved. The counter is already stored.
		if err := a.vault.setPolicy(ctx, req.kind, req.name, *allow, nil); err != nil {
			a.cfg.Logger.Error("saving an allowed-commands list after an approval failed", "error", err)
			result["policy_error"] = httpapi.Message(err)
		} else {
			a.audit.record(ctx, "policy_set", merge(audit, fields{"kind": req.kind, "name": req.name, "mode": allow.Mode, "commands": allow.Commands}))
		}
	}
	httpapi.WriteJSON(w, http.StatusOK, result)
	return nil
}

func (a *App) allowField(body object, req *request, approve []byte) (*Policy, []byte, error) {
	allow, err := body.obj("allow")
	if err != nil {
		return nil, nil, err
	}
	modeRaw, err := allow.str("mode")
	if err != nil {
		return nil, nil, err
	}
	mode, err := requireChoice(modeRaw, "mode", "enforce", "warn")
	if err != nil {
		return nil, nil, err
	}
	commands, err := policyCommands(allow)
	if err != nil {
		return nil, nil, err
	}
	if !slices.Contains(commands, req.command) {
		return nil, nil, httpapi.Errorf(http.StatusBadRequest, "bad_request", "allow.commands must include the request's command")
	}
	nonce, err := a.consumeNonce(allow, "set-policy")
	if err != nil {
		return nil, nil, err
	}
	setPolicy := protocol.OpChallenge("set-policy", nonce, opFields(req.kind, req.name, mode, commands)...)
	return &Policy{Mode: mode, Commands: commands}, protocol.ApproveAndAllowChallenge(approve, setPolicy), nil
}

func opFields(kind, name, mode string, commands []string) [][]byte {
	out := [][]byte{[]byte(kind), []byte(name), []byte(mode)}
	for _, c := range commands {
		out = append(out, []byte(c))
	}
	return out
}

func (a *App) deny(w http.ResponseWriter, r *http.Request, params []string) error {
	// Denying needs no signature: the worst outcome is that a request is not used (docs/design.md).
	id, err := requireRequestID(params[0])
	if err != nil {
		return err
	}
	if _, err := readObject(w, r); err != nil {
		return err
	}
	if err := a.queue.deny(r.Context(), id); err != nil {
		return err
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]string{"status": "denied"})
	return nil
}

// ---- first-time setup ----

func (a *App) setup(w http.ResponseWriter, r *http.Request, _ []string) error {
	ctx := r.Context()
	body, err := readObject(w, r)
	if err != nil {
		return err
	}
	if doc, err := a.vault.snapshot(ctx); err != nil {
		return err
	} else if doc != nil {
		return httpapi.Errorf(http.StatusConflict, "already_initialized", "the vault already exists")
	}
	nonce, err := a.consumeNonce(body, "setup")
	if err != nil {
		return err
	}
	code, _ := body.str("setup_code")
	if !a.vault.checkSetupCode(code) {
		a.audit.record(ctx, "setup_rejected", fields{"reason": "bad_setup_code"})
		return httpapi.Errorf(http.StatusForbidden, "bad_setup_code", "wrong setup code")
	}
	name, err := passkeyName(body)
	if err != nil {
		return err
	}
	cred, err := a.register(body, nonce, name)
	if err != nil {
		return err
	}
	if err := a.vault.initialize(ctx, cred); err != nil {
		return err
	}
	a.audit.record(ctx, "vault_initialized", fields{"credential_id": cred.ID, "credential_name": name, "aaguid": cred.AAGUID})
	httpapi.WriteJSON(w, http.StatusCreated, map[string]string{"status": "initialized", "credential_id": cred.ID})
	return nil
}

func passkeyName(body object) (string, error) {
	name, err := body.str("name")
	if err != nil {
		return "", err
	}
	if err := protocol.ValidateMeta(name, "name"); err != nil {
		return "", httpapi.Errorf(http.StatusBadRequest, "bad_request", "%s", err)
	}
	if strings.TrimSpace(name) == "" || len([]rune(name)) > maxLabel {
		return "", httpapi.Errorf(http.StatusBadRequest, "bad_request", "name must be 1-%d characters", maxLabel)
	}
	return name, nil
}

func (a *App) register(body object, nonce []byte, name string) (Credential, error) {
	wrappedRaw, err := body.obj("wrapped_master_key")
	if err != nil {
		return Credential{}, errWebAuthn("malformed wrapped_master_key")
	}
	iv, ivErr := wrappedRaw.b64("iv")
	ct, ctErr := wrappedRaw.b64("ct")
	if ivErr != nil || ctErr != nil || len(iv) != 12 || len(ct) != 48 {
		return Credential{}, errWebAuthn("wrapped_master_key must be a 12-byte iv and a 48-byte ct")
	}
	cred, err := verifyRegistration(body["registration"], protocol.OpChallenge("register", nonce, []byte(name)),
		a.cfg.RPID, a.cfg.Origin, name, Wrapped{IV: protocol.B64(iv), CT: protocol.B64(ct)})
	if err != nil {
		return Credential{}, err
	}
	cred.CreatedAt = protocol.ISOTime(a.now())
	return cred, nil
}

// ---- items ----

func (a *App) putItem(w http.ResponseWriter, r *http.Request, _ []string) error {
	ctx := r.Context()
	body, err := readObject(w, r)
	if err != nil {
		return err
	}
	name, err := nameField(body, "name")
	if err != nil {
		return err
	}
	site, account := "", ""
	for _, f := range []struct {
		field string
		dst   *string
	}{{"site", &site}, {"account", &account}} {
		if *f.dst, err = body.str(f.field); err != nil {
			return err
		}
		if err := protocol.ValidateMeta(*f.dst, f.field); err != nil {
			return httpapi.Errorf(http.StatusBadRequest, "bad_request", "%s", err)
		}
	}
	iv, err := body.b64("iv")
	if err != nil {
		return err
	}
	ct, err := body.b64("ct")
	if err != nil {
		return err
	}
	if len(iv) != 12 || len(ct) < minItemCT || len(ct) > maxItemCT {
		return httpapi.Errorf(http.StatusBadRequest, "bad_request", "iv must be 12 bytes and ct %d-%d bytes", minItemCT, maxItemCT)
	}
	doc, err := a.vault.requireInitialized(ctx)
	if err != nil {
		return err
	}
	audit, s, err := a.authorize(doc, body, "put-item", []byte(name), []byte(site), []byte(account))
	if err != nil {
		return err
	}
	if err := a.vault.putItem(ctx, name, Item{Site: site, Account: account, IV: protocol.B64(iv), CT: protocol.B64(ct)}, s); err != nil {
		return err
	}
	a.audit.record(ctx, "item_put", merge(audit, fields{"name": name, "site": site, "account": account}))
	httpapi.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	return nil
}

func (a *App) deleteItem(w http.ResponseWriter, r *http.Request, params []string) error {
	ctx := r.Context()
	name := params[0]
	body, err := readObject(w, r)
	if err != nil {
		return err
	}
	doc, err := a.vault.requireInitialized(ctx)
	if err != nil {
		return err
	}
	if _, ok := doc.Items[name]; !ok {
		return httpapi.Errorf(http.StatusNotFound, "unknown_secret", "no such item")
	}
	audit, s, err := a.authorize(doc, body, "delete-item", []byte(name))
	if err != nil {
		return err
	}
	if err := a.vault.deleteItem(ctx, name, s); err != nil {
		return err
	}
	a.audit.record(ctx, "item_deleted", merge(audit, fields{"name": name}))
	httpapi.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	return nil
}

// ---- allowed-commands lists ----

func policySubject(body object) (string, string, error) {
	kindRaw, err := body.str("kind")
	if err != nil {
		return "", "", err
	}
	kind, err := requireChoice(kindRaw, "kind", "secret", "ask")
	if err != nil {
		return "", "", err
	}
	name, err := nameField(body, "name")
	return kind, name, err
}

func policyCommands(body object) ([]string, error) {
	var commands []string
	if err := json.Unmarshal(body["commands"], &commands); err != nil || len(commands) < 1 || len(commands) > protocol.MaxPolicyCommands {
		return nil, httpapi.Errorf(http.StatusBadRequest, "bad_request", "commands must be a list of 1-%d commands", protocol.MaxPolicyCommands)
	}
	seen := map[string]bool{}
	for _, c := range commands {
		if err := protocol.ValidateCommand(c); err != nil {
			return nil, httpapi.Errorf(http.StatusBadRequest, "invalid_command", "%s", err)
		}
		if seen[c] {
			return nil, httpapi.Errorf(http.StatusBadRequest, "bad_request", "commands must not repeat")
		}
		seen[c] = true
	}
	return commands, nil
}

func (a *App) setPolicy(w http.ResponseWriter, r *http.Request, _ []string) error {
	ctx := r.Context()
	body, err := readObject(w, r)
	if err != nil {
		return err
	}
	kind, name, err := policySubject(body)
	if err != nil {
		return err
	}
	modeRaw, err := body.str("mode")
	if err != nil {
		return err
	}
	mode, err := requireChoice(modeRaw, "mode", "enforce", "warn")
	if err != nil {
		return err
	}
	commands, err := policyCommands(body)
	if err != nil {
		return err
	}
	doc, err := a.vault.requireInitialized(ctx)
	if err != nil {
		return err
	}
	audit, s, err := a.authorize(doc, body, "set-policy", opFields(kind, name, mode, commands)...)
	if err != nil {
		return err
	}
	if err := a.vault.setPolicy(ctx, kind, name, Policy{Mode: mode, Commands: commands}, s); err != nil {
		return err
	}
	a.audit.record(ctx, "policy_set", merge(audit, fields{"kind": kind, "name": name, "mode": mode, "commands": commands}))
	httpapi.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	return nil
}

func (a *App) deletePolicy(w http.ResponseWriter, r *http.Request, _ []string) error {
	ctx := r.Context()
	body, err := readObject(w, r)
	if err != nil {
		return err
	}
	kind, name, err := policySubject(body)
	if err != nil {
		return err
	}
	doc, err := a.vault.requireInitialized(ctx)
	if err != nil {
		return err
	}
	if _, ok := doc.policy(kind, name); !ok { // before using up the nonce
		return httpapi.Errorf(http.StatusNotFound, "unknown_policy", "no such policy")
	}
	audit, s, err := a.authorize(doc, body, "delete-policy", []byte(kind), []byte(name))
	if err != nil {
		return err
	}
	if err := a.vault.deletePolicy(ctx, kind, name, s); err != nil {
		return err
	}
	a.audit.record(ctx, "policy_deleted", merge(audit, fields{"kind": kind, "name": name}))
	httpapi.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	return nil
}

// ---- passkeys ----

func (a *App) addCredential(w http.ResponseWriter, r *http.Request, _ []string) error {
	ctx := r.Context()
	body, err := readObject(w, r)
	if err != nil {
		return err
	}
	name, err := passkeyName(body)
	if err != nil {
		return err
	}
	doc, err := a.vault.requireInitialized(ctx)
	if err != nil {
		return err
	}
	nonce, err := a.consumeNonce(body, "add-credential")
	if err != nil {
		return err
	}
	cred, err := a.register(body, nonce, name)
	if err != nil {
		return err
	}
	newID, err := protocol.UnB64(cred.ID)
	if err != nil {
		return err
	}
	// Signed by a passkey already in the vault: the new one is not in doc yet.
	audit, s, err := a.assert(doc, body, protocol.OpChallenge("add-credential", nonce, newID, []byte(name)))
	if err != nil {
		return err
	}
	if err := a.vault.addCredential(ctx, cred, s); err != nil {
		return err
	}
	a.audit.record(ctx, "credential_added", merge(audit, fields{"new_credential_id": cred.ID, "new_credential_name": name, "aaguid": cred.AAGUID}))
	httpapi.WriteJSON(w, http.StatusCreated, map[string]string{"status": "ok", "credential_id": cred.ID})
	return nil
}

func (a *App) deleteCredential(w http.ResponseWriter, r *http.Request, params []string) error {
	ctx := r.Context()
	id := params[0]
	body, err := readObject(w, r)
	if err != nil {
		return err
	}
	doc, err := a.vault.requireInitialized(ctx)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(doc.Credentials, func(c Credential) bool { return c.ID == id }) {
		return httpapi.Errorf(http.StatusNotFound, "unknown_credential", "no such passkey")
	}
	rawID, err := protocol.UnB64(id)
	if err != nil {
		return httpapi.Errorf(http.StatusBadRequest, "bad_request", "id must be base64url")
	}
	audit, s, err := a.authorize(doc, body, "delete-credential", rawID)
	if err != nil {
		return err
	}
	if err := a.vault.deleteCredential(ctx, id, s); err != nil {
		return err
	}
	a.audit.record(ctx, "credential_deleted", merge(audit, fields{"deleted_credential_id": id}))
	httpapi.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	return nil
}

// ---- helpers ----

func (a *App) consumeNonce(body object, op string) ([]byte, error) {
	nonce, err := body.b64("nonce")
	if err != nil {
		return nil, err
	}
	if !a.nonces.consume(nonce, op) {
		return nil, httpapi.Errorf(http.StatusBadRequest, "invalid_nonce", "nonce is unknown or expired; start again")
	}
	return nonce, nil
}

func (a *App) assert(doc *Document, body object, challenge []byte) (fields, *signer, error) {
	if !body.has("assertion") {
		return nil, nil, errWebAuthn("assertion must be an object")
	}
	return verifyAssertion(doc, body["assertion"], challenge, a.cfg.RPID, a.cfg.Origin)
}

// authorize uses up the body's nonce for op and checks a passkey's signature over op's challenge.
func (a *App) authorize(doc *Document, body object, op string, parts ...[]byte) (fields, *signer, error) {
	nonce, err := a.consumeNonce(body, op)
	if err != nil {
		return nil, nil, err
	}
	return a.assert(doc, body, protocol.OpChallenge(op, nonce, parts...))
}

// checkCommand refuses a command that a strict allowed-commands list leaves out, on either door. The
// error does not list the allowed commands.
func (a *App) checkCommand(ctx context.Context, doc *Document, kind, name, command string) error {
	if doc.commandAllowed(kind, name, command) {
		return nil
	}
	a.audit.record(ctx, "request_refused", merge(subjectFields(kind, name, ""), fields{"reason": "command_not_allowed", "command": command}))
	return httpapi.Errorf(http.StatusForbidden, "command_not_allowed", "the command is not on the allowed list for %s", name)
}
