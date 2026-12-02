package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/get-offchat/offchat/internal/fsutil"
	"github.com/get-offchat/offchat/internal/httpapi"
	"github.com/get-offchat/offchat/internal/protocol"
	"github.com/get-offchat/offchat/internal/store"
)

// vaultFormat names the document format. Changing it is a breaking change.
const vaultFormat = "offchat/vault/v1"

// Document is the whole vault: passkeys, encrypted items and allowed-commands lists. It holds
// ciphertext and metadata only.
type Document struct {
	Format      string            `json:"format"`
	RPID        string            `json:"rp_id"`
	CreatedAt   string            `json:"created_at"`
	Credentials []Credential      `json:"credentials"`
	Items       map[string]Item   `json:"items"`
	Policies    map[string]Policy `json:"policies,omitempty"`
}

// Credential is a registered passkey.
type Credential struct {
	ID               string  `json:"id"`         // base64url credential id
	Name             string  `json:"name"`       // chosen by the person
	PublicKey        string  `json:"public_key"` // base64url COSE key
	SignCount        uint32  `json:"sign_count"`
	AAGUID           string  `json:"aaguid"`
	CreatedAt        string  `json:"created_at"`
	WrappedMasterKey Wrapped `json:"wrapped_master_key"`
}

// Wrapped is the master key, AES-GCM-encrypted with the key that one passkey's PRF output derives.
type Wrapped struct {
	IV string `json:"iv"`
	CT string `json:"ct"`
}

// Item is one encrypted secret with its metadata.
type Item struct {
	Site      string `json:"site"`
	Account   string `json:"account"`
	IV        string `json:"iv"`
	CT        string `json:"ct"`
	UpdatedAt string `json:"updated_at"`
}

// Policy is an allowed-commands list for a secret or a question.
type Policy struct {
	Mode      string   `json:"mode"` // "enforce" or "warn"
	Commands  []string `json:"commands"`
	UpdatedAt string   `json:"updated_at"`
}

// signer is a passkey that just signed, with its new signature counter.
type signer struct {
	id    string
	count uint32
}

func errNotInitialized() error {
	return httpapi.Errorf(http.StatusConflict, "vault_not_initialized", "the vault has not been set up yet")
}

// vault applies the rules on top of a store. Every change reads the latest document, applies the rule
// and saves with compare-and-swap, retrying on conflict, so concurrent writers never lose an update.
// A signer's new counter is checked and stored in the same save as the change.
type vault struct {
	store         store.Vault
	rpID          string
	setupCodePath string
}

const casRetries = 5

func openVault(ctx context.Context, s store.Vault, rpID, setupCodePath string) (*vault, error) {
	v := &vault{store: s, rpID: rpID, setupCodePath: setupCodePath}
	doc, err := v.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if doc != nil {
		if doc.Format != vaultFormat {
			return nil, fmt.Errorf("unknown vault format %q", doc.Format)
		}
		if doc.RPID != rpID {
			return nil, fmt.Errorf("vault RP ID (%s) differs from the configured RP ID (%s): passkeys are bound "+
				"to the address the vault was created at", doc.RPID, rpID)
		}
	}
	return v, nil
}

// snapshot loads the current document, or nil before setup. Load it once per request and reuse it.
func (v *vault) snapshot(ctx context.Context) (*Document, error) {
	raw, _, err := v.store.Load(ctx)
	if err != nil || raw == nil {
		return nil, err
	}
	var doc Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if doc.Items == nil {
		doc.Items = map[string]Item{}
	}
	return &doc, nil
}

func (v *vault) requireInitialized(ctx context.Context) (*Document, error) {
	doc, err := v.snapshot(ctx)
	if err == nil && doc == nil {
		err = errNotInitialized()
	}
	return doc, err
}

// ---- setup code: readable only by whoever can read the data directory ----

const setupAlphabet = "ABCDEFGHJKMNPQRSTVWXYZ23456789" // no 0/O/1/I/L/U

// ensureSetupCode creates (or reads) the setup code while the vault does not exist yet.
func (v *vault) ensureSetupCode(ctx context.Context) (string, error) {
	doc, err := v.snapshot(ctx)
	if err != nil || doc != nil {
		return "", err
	}
	if raw, err := os.ReadFile(v.setupCodePath); err == nil {
		return strings.TrimSpace(string(raw)), nil
	}
	code := make([]byte, 0, 23)
	for i := range 20 {
		if i > 0 && i%5 == 0 {
			code = append(code, '-')
		}
		code = append(code, setupAlphabet[randIndex(len(setupAlphabet))])
	}
	return string(code), fsutil.WriteFileAtomic(v.setupCodePath, append(code, '\n'))
}

func randIndex(n int) int {
	for {
		var b [1]byte
		_, _ = rand.Read(b[:])
		if int(b[0]) < 256-256%n { // reject to avoid modulo bias
			return int(b[0]) % n
		}
	}
}

func (v *vault) checkSetupCode(given string) bool {
	raw, err := os.ReadFile(v.setupCodePath)
	if err != nil {
		return false
	}
	norm := func(s string) []byte {
		return []byte(strings.Map(func(r rune) rune {
			if strings.ContainsRune(" -\n\t", r) {
				return -1
			}
			return r
		}, strings.ToUpper(s)))
	}
	return subtle.ConstantTimeCompare(norm(given), norm(string(raw))) == 1
}

// ---- writes ----

// mutate applies s and change to the latest document and saves it. With no change and an unchanged
// counter nothing is written.
func (v *vault) mutate(ctx context.Context, change func(*Document) error, s *signer) error {
	for range casRetries {
		raw, revision, err := v.store.Load(ctx)
		if err != nil {
			return err
		}
		if raw == nil {
			return errNotInitialized()
		}
		var doc Document
		if err := json.Unmarshal(raw, &doc); err != nil {
			return err
		}
		if doc.Items == nil {
			doc.Items = map[string]Item{}
		}
		counterChanged, err := applySigner(&doc, s)
		if err != nil {
			return err
		}
		if change == nil && !counterChanged {
			return nil
		}
		if change != nil {
			if err := change(&doc); err != nil {
				return err
			}
		}
		out, err := json.Marshal(doc)
		if err != nil {
			return err
		}
		if _, err := v.store.Save(ctx, out, revision); errors.Is(err, store.ErrConflict) {
			continue
		} else if err != nil {
			return err
		}
		return nil
	}
	return httpapi.Errorf(http.StatusServiceUnavailable, "storage_conflict", "the vault is being changed concurrently; try again")
}

// applySigner checks and stores the signer's new counter; it reports whether the document changed.
func applySigner(doc *Document, s *signer) (bool, error) {
	if s == nil {
		return false, nil
	}
	i := slices.IndexFunc(doc.Credentials, func(c Credential) bool { return c.ID == s.id })
	if i < 0 {
		return false, httpapi.Errorf(http.StatusForbidden, "unknown_credential", "this passkey is not registered")
	}
	c := &doc.Credentials[i]
	if (s.count != 0 || c.SignCount != 0) && s.count <= c.SignCount {
		return false, httpapi.Errorf(http.StatusBadRequest, "invalid_webauthn", "signature counter did not increase; possible cloned authenticator")
	}
	changed := c.SignCount != s.count
	c.SignCount = s.count
	return changed, nil
}

func (v *vault) initialize(ctx context.Context, c Credential) error {
	doc := Document{Format: vaultFormat, RPID: v.rpID, CreatedAt: protocol.ISOTime(time.Now()),
		Credentials: []Credential{c}, Items: map[string]Item{}}
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if _, err := v.store.Save(ctx, raw, 0); errors.Is(err, store.ErrConflict) {
		return httpapi.Errorf(http.StatusConflict, "already_initialized", "the vault already exists")
	} else if err != nil {
		return err
	}
	_ = os.Remove(v.setupCodePath)
	return nil
}

func (v *vault) recordSignature(ctx context.Context, s *signer) error { return v.mutate(ctx, nil, s) }

func (v *vault) addCredential(ctx context.Context, c Credential, s *signer) error {
	return v.mutate(ctx, func(d *Document) error {
		if slices.ContainsFunc(d.Credentials, func(x Credential) bool { return x.ID == c.ID }) {
			return httpapi.Errorf(http.StatusConflict, "duplicate_credential", "this passkey is already registered")
		}
		d.Credentials = append(d.Credentials, c)
		return nil
	}, s)
}

func (v *vault) deleteCredential(ctx context.Context, id string, s *signer) error {
	return v.mutate(ctx, func(d *Document) error {
		rest := slices.DeleteFunc(slices.Clone(d.Credentials), func(c Credential) bool { return c.ID == id })
		if len(rest) == len(d.Credentials) {
			return httpapi.Errorf(http.StatusNotFound, "unknown_credential", "no such passkey")
		}
		if len(rest) == 0 {
			return httpapi.Errorf(http.StatusConflict, "last_credential", "the last passkey cannot be deleted")
		}
		d.Credentials = rest
		return nil
	}, s)
}

func (v *vault) putItem(ctx context.Context, name string, it Item, s *signer) error {
	return v.mutate(ctx, func(d *Document) error {
		it.UpdatedAt = protocol.ISOTime(time.Now())
		d.Items[name] = it
		return nil
	}, s)
}

func (v *vault) deleteItem(ctx context.Context, name string, s *signer) error {
	return v.mutate(ctx, func(d *Document) error {
		if _, ok := d.Items[name]; !ok {
			return httpapi.Errorf(http.StatusNotFound, "unknown_secret", "no such item")
		}
		delete(d.Items, name)
		// A new item under the same name must not silently inherit the old list.
		delete(d.Policies, policyKey("secret", name))
		return nil
	}, s)
}

func (v *vault) setPolicy(ctx context.Context, kind, name string, p Policy, s *signer) error {
	return v.mutate(ctx, func(d *Document) error {
		if _, ok := d.Items[name]; kind == "secret" && !ok {
			return httpapi.Errorf(http.StatusNotFound, "unknown_secret", "no such item")
		}
		if d.Policies == nil {
			d.Policies = map[string]Policy{}
		}
		p.UpdatedAt = protocol.ISOTime(time.Now())
		d.Policies[policyKey(kind, name)] = p
		return nil
	}, s)
}

func (v *vault) deletePolicy(ctx context.Context, kind, name string, s *signer) error {
	return v.mutate(ctx, func(d *Document) error {
		if _, ok := d.Policies[policyKey(kind, name)]; !ok {
			return httpapi.Errorf(http.StatusNotFound, "unknown_policy", "no such policy")
		}
		delete(d.Policies, policyKey(kind, name))
		return nil
	}, s)
}

// ---- allowed-commands lists ----

func policyKey(kind, name string) string { return kind + ":" + name }

func (d *Document) policy(kind, name string) (Policy, bool) {
	if d == nil {
		return Policy{}, false
	}
	p, ok := d.Policies[policyKey(kind, name)]
	return p, ok
}

// commandAllowed is false only when a strict ("enforce") list leaves the command out. Matching is exact.
func (d *Document) commandAllowed(kind, name, command string) bool {
	p, ok := d.policy(kind, name)
	return !ok || p.Mode != "enforce" || slices.Contains(p.Commands, command)
}

// policyList returns every list as {kind, name, mode, commands, updated_at}, sorted.
func (d *Document) policyList() []map[string]any {
	out := []map[string]any{}
	if d == nil {
		return out
	}
	for _, k := range slices.Sorted(maps.Keys(d.Policies)) {
		kind, name, _ := strings.Cut(k, ":")
		p := d.Policies[k]
		out = append(out, map[string]any{"kind": kind, "name": name, "mode": p.Mode, "commands": p.Commands, "updated_at": p.UpdatedAt})
	}
	return out
}
