package server

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/get-offchat/offchat/internal/protocol"
)

// A software authenticator and a fake approval page, for tests. The real page code is exercised by the
// browser end-to-end tests.

const (
	flagUP, flagUV, flagBE, flagBS, flagAT = 0x01, 0x04, 0x08, 0x10, 0x40
)

type softCred struct {
	id    []byte
	key   *ecdsa.PrivateKey
	count uint32
}

type softAuth struct {
	rpID, origin string
	uv           bool
	counter      bool // whether signatures carry an increasing counter
}

func (a *softAuth) clientData(typ string, challenge []byte, origin string) []byte {
	if origin == "" {
		origin = a.origin
	}
	raw, _ := json.Marshal(map[string]any{"type": typ, "challenge": protocol.B64(challenge), "origin": origin, "crossOrigin": false})
	return raw
}

func (a *softAuth) flags(extra byte) byte {
	f := byte(flagUP|flagBE|flagBS) | extra
	if a.uv {
		f |= flagUV
	}
	return f
}

func (a *softAuth) create(t *testing.T, challenge []byte, origin string) (*softCred, json.RawMessage) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cred := &softCred{id: protocol.RandomBytes(20), key: key}
	pub, _ := key.PublicKey.Bytes() // 0x04 || X || Y
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:]})
	rpHash := sha256.Sum256([]byte(a.rpID))
	auth := append([]byte{}, rpHash[:]...)
	auth = append(auth, a.flags(flagAT))
	auth = binary.BigEndian.AppendUint32(auth, 0)
	auth = append(auth, make([]byte, 16)...) // AAGUID
	auth = binary.BigEndian.AppendUint16(auth, uint16(len(cred.id)))
	auth = append(auth, cred.id...)
	auth = append(auth, cose...)
	att, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth})
	reg, _ := json.Marshal(map[string]any{
		"id": protocol.B64(cred.id), "rawId": protocol.B64(cred.id), "type": "public-key",
		"authenticatorAttachment": nil, "clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON": protocol.B64(a.clientData("webauthn.create", challenge, origin)), "attestationObject": protocol.B64(att), "transports": []string{},
		},
	})
	return cred, reg
}

func (a *softAuth) get(t *testing.T, cred *softCred, challenge []byte) json.RawMessage {
	t.Helper()
	if a.counter {
		cred.count++
	}
	rpHash := sha256.Sum256([]byte(a.rpID))
	auth := append(append([]byte{}, rpHash[:]...), a.flags(0))
	auth = binary.BigEndian.AppendUint32(auth, cred.count)
	cd := a.clientData("webauthn.get", challenge, "")
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, auth...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, cred.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{
		"id": protocol.B64(cred.id), "rawId": protocol.B64(cred.id), "type": "public-key",
		"authenticatorAttachment": nil, "clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON": protocol.B64(cd), "authenticatorData": protocol.B64(auth),
			"signature": protocol.B64(sig), "userHandle": nil,
		},
	})
	return raw
}

// approver plays the approval page against the approver door.
type approver struct {
	t      *testing.T
	base   string
	origin string
	auth   *softAuth
	creds  []*softCred
	master []byte // the vault's master key (the page unwraps it with PRF; tests keep it)
}

func (p *approver) call(method, path string, body any, origin ...string) (int, map[string]any) {
	p.t.Helper()
	var reader io.Reader = http.NoBody
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, p.base+path, reader)
	if err != nil {
		p.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	o := p.origin
	if len(origin) > 0 {
		o = origin[0]
	}
	if o != "" {
		req.Header.Set("Origin", o)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func (p *approver) state() map[string]any {
	_, s := p.call(http.MethodGet, "/api/state", nil)
	return s
}

func (p *approver) nonce(op string) []byte {
	p.t.Helper()
	st, body := p.call(http.MethodPost, "/api/nonce", map[string]string{"op": op})
	if st != http.StatusOK {
		p.t.Fatalf("nonce %s: %d %v", op, st, body)
	}
	n, _ := protocol.UnB64(body["nonce"].(string))
	return n
}

func (p *approver) signOp(op string, by *softCred, fields ...[]byte) map[string]any {
	nonce := p.nonce(op)
	return map[string]any{"nonce": protocol.B64(nonce), "assertion": p.auth.get(p.t, by, protocol.OpChallenge(op, nonce, fields...))}
}

func wrappedFor() map[string]string { // the server checks only the shape
	return map[string]string{"iv": protocol.B64(protocol.RandomBytes(12)), "ct": protocol.B64(protocol.RandomBytes(48))}
}

func (p *approver) setup(code string) (int, map[string]any) {
	nonce := p.nonce("setup")
	cred, reg := p.auth.create(p.t, protocol.OpChallenge("register", nonce, []byte("soft")), "")
	st, body := p.call(http.MethodPost, "/api/setup", map[string]any{
		"setup_code": code, "nonce": protocol.B64(nonce), "name": "soft", "registration": reg, "wrapped_master_key": wrappedFor(),
	})
	if st == http.StatusCreated {
		p.creds = append(p.creds, cred)
		p.master = protocol.RandomBytes(32)
	}
	return st, body
}

func (p *approver) putItem(name, site, account, secret string) (int, map[string]any) {
	nonce := p.nonce("put-item")
	block, _ := aes.NewCipher(p.master)
	gcm, _ := cipher.NewGCM(block)
	iv := protocol.RandomBytes(12)
	ct := gcm.Seal(nil, iv, []byte(secret), protocol.ItemAAD(name, site, account))
	return p.call(http.MethodPost, "/api/items", map[string]any{
		"nonce": protocol.B64(nonce), "name": name, "site": site, "account": account,
		"iv": protocol.B64(iv), "ct": protocol.B64(ct),
		"assertion": p.auth.get(p.t, p.creds[0], protocol.OpChallenge("put-item", nonce, []byte(name), []byte(site), []byte(account))),
	})
}

// view loads a request as the page does.
func (p *approver) view(id string) map[string]any {
	p.t.Helper()
	st, v := p.call(http.MethodGet, "/api/requests/"+id, nil)
	if st != http.StatusOK {
		p.t.Fatalf("view %s: %d %v", id, st, v)
	}
	return v
}

func requesterKey(t *testing.T, v map[string]any) (*rsa.PublicKey, []byte) {
	t.Helper()
	der, _ := protocol.UnB64(v["pubkey"].(string))
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	return key.(*rsa.PublicKey), der
}

// approve releases a stored secret like the page: decrypt the item, encrypt it to the requester's key,
// sign the approval. signCommand signs another command than the request's (for negative tests).
func (p *approver) approve(id, signCommand string, allow ...any) (int, map[string]any) {
	p.t.Helper()
	v := p.view(id)
	pub, der := requesterKey(p.t, v)
	it := v["item"].(map[string]any)
	iv, _ := protocol.UnB64(it["iv"].(string))
	ct, _ := protocol.UnB64(it["ct"].(string))
	block, _ := aes.NewCipher(p.master)
	gcm, _ := cipher.NewGCM(block)
	plain, err := gcm.Open(nil, iv, ct, protocol.ItemAAD(it["name"].(string), it["site"].(string), it["account"].(string)))
	if err != nil {
		p.t.Fatal(err)
	}
	enc, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, plain, protocol.OAEPLabel(id, v["command"].(string), der))
	command := v["command"].(string)
	if signCommand != "" {
		command = signCommand
	}
	challenge := protocol.ApproveChallenge(id, v["secret"].(string), command, der)
	body := map[string]any{"ciphertext": protocol.B64(enc)}
	if len(allow) == 2 {
		challenge = protocol.ApproveAndAllowChallenge(challenge, allow[1].([]byte))
		body["allow"] = allow[0]
	}
	body["assertion"] = p.auth.get(p.t, p.creds[0], challenge)
	return p.call(http.MethodPost, "/api/requests/"+id+"/approve", body)
}

// answer sends a typed answer like the page: encrypt, then sign the challenge over that ciphertext.
func (p *approver) answer(id, value string, sign bool) (int, map[string]any) {
	p.t.Helper()
	v := p.view(id)
	pub, der := requesterKey(p.t, v)
	label := protocol.AskOAEPLabel(id, v["name"].(string), v["prompt"].(string), v["command"].(string), der)
	enc, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, []byte(value), label)
	body := map[string]any{"ciphertext": protocol.B64(enc)}
	if sign {
		ch := protocol.ApproveAskChallenge(id, v["name"].(string), v["prompt"].(string), v["command"].(string), der, enc)
		body["assertion"] = p.auth.get(p.t, p.creds[0], ch)
	}
	return p.call(http.MethodPost, "/api/requests/"+id+"/approve", body)
}

func (p *approver) allowField(kind, name, mode string, commands ...string) (map[string]any, []byte) {
	nonce := p.nonce("set-policy")
	return map[string]any{"nonce": protocol.B64(nonce), "mode": mode, "commands": commands},
		protocol.OpChallenge("set-policy", nonce, opFields(kind, name, mode, commands)...)
}

func (p *approver) setPolicy(kind, name, mode string, commands ...string) (int, map[string]any) {
	body := p.signOp("set-policy", p.creds[0], opFields(kind, name, mode, commands)...)
	body["kind"], body["name"], body["mode"], body["commands"] = kind, name, mode, commands
	return p.call(http.MethodPost, "/api/policies", body)
}

func contains(haystack, needle string) bool { return strings.Contains(haystack, needle) }

func bytesB64(b []byte) string { return protocol.B64(b) }

func opChallengeFor(op string, nonce []byte, field string) []byte {
	return protocol.OpChallenge(op, nonce, []byte(field))
}

func opChallengeFor2(op string, nonce, field1 []byte, field2 string) []byte {
	return protocol.OpChallenge(op, nonce, field1, []byte(field2))
}
