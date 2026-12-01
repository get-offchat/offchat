// Command vectorsgen writes protocol/vectors/*.json from the rules in package protocol.
//
//	go run ./internal/protocol/vectorsgen -out protocol/vectors
//
// Deterministic values (labels, challenges, HKDF, AES-GCM with fixed IVs) are computed from fixed
// inputs. RSA-OAEP is randomized, so its vectors are fixed ciphertexts made with the public test keys
// in test-keys.json; regenerating changes those ciphertexts. Only regenerate when a rule changes.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/get-offchat/offchat/internal/protocol"
)

const note = "offchat test vectors v1. Bytes are hex; keys and DER are base64url without padding. " +
	"Test-only keys: never use them."

var (
	ids      = []string{"Q2v9b3nqk1mJt0x4H8sRZw", "AAAAAAAAAAAAAAAAAAAAAA"}
	commands = []string{
		"gh auth login --with-token",
		"curl -u me:$SECRET https://example.com/api",
		`login --site bücher.example "with spaces" ✓`,
	}
)

type vectors map[string]any

func main() {
	out := flag.String("out", "protocol/vectors", "output directory (holds test-keys.json)")
	flag.Parse()
	if err := run(*out); err != nil {
		log.Fatal(err)
	}
}

func run(dir string) error {
	keys, err := loadKeys(filepath.Join(dir, "test-keys.json"))
	if err != nil {
		return err
	}
	pub2048, err := spki(&keys[2048].PublicKey)
	if err != nil {
		return err
	}
	files := map[string]vectors{
		"label.json":             labels(pub2048),
		"approve-challenge.json": approveChallenges(pub2048),
		"op-challenge.json":      opChallenges(),
		"approve-and-allow.json": approveAndAllow(),
		"label-ask.json":         askLabels(pub2048),
		"keys.json":              vaultKeys(),
	}
	if files["rsa-oaep.json"], err = rsaVectors(keys); err != nil {
		return err
	}
	if files["rsa-oaep-ask.json"], err = rsaAskVectors(keys); err != nil {
		return err
	}
	for name, v := range files {
		v["note"] = note
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name), append(b, '\n'), 0o600); err != nil {
			return err
		}
	}
	fmt.Printf("wrote %d files to %s\n", len(files), dir)
	return nil
}

func loadKeys(path string) (map[int]*rsa.PrivateKey, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // a path given by the developer running the generator
	if err != nil {
		return nil, err
	}
	var f struct {
		PKCS8 map[string]string `json:"pkcs8_base64url"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, err
	}
	keys := map[int]*rsa.PrivateKey{}
	for bits, enc := range f.PKCS8 {
		der, err := protocol.UnB64(enc)
		if err != nil {
			return nil, err
		}
		k, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, err
		}
		n, err := strconv.Atoi(bits)
		if err != nil {
			return nil, err
		}
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("test key %s is not RSA", bits)
		}
		keys[n] = rk
	}
	return keys, nil
}

func spki(pub *rsa.PublicKey) ([]byte, error) { return x509.MarshalPKIXPublicKey(pub) }

func flip(b []byte) []byte {
	c := append([]byte(nil), b...)
	c[len(c)-1] ^= 1
	return c
}

func labels(pub []byte) vectors {
	var cases []map[string]string
	for _, c := range [][2]string{{ids[0], commands[0]}, {ids[0], commands[2]}, {ids[1], commands[1]}} {
		cases = append(cases, map[string]string{
			"id": c[0], "command": c[1], "pubkey": protocol.B64(pub),
			"label_hex": hex.EncodeToString(protocol.OAEPLabel(c[0], c[1], pub)),
		})
	}
	return vectors{"rule": "lp('" + protocol.TagLabel + "') || lp(id) || lp(command) || lp(pubkey_der), lp(x)=u32be(len)||x", "cases": cases}
}

func approveChallenges(pub []byte) vectors {
	var cases []map[string]string
	for i, s := range []string{"github", "example.com", "kr.site"} {
		id, cmd := ids[i%2], commands[i]
		cases = append(cases, map[string]string{
			"id": id, "secret": s, "command": cmd, "pubkey": protocol.B64(pub),
			"challenge_hex": hex.EncodeToString(protocol.ApproveChallenge(id, s, cmd, pub)),
		})
	}
	return vectors{"rule": "SHA-256(lp('" + protocol.TagApprove + "') || lp(id) || lp(secret) || lp(command) || lp(pubkey_der))", "cases": cases}
}

func opChallenges() vectors {
	nonce := make([]byte, 16)
	for i := range nonce {
		nonce[i] = byte(i)
	}
	type opCase struct {
		Op        string   `json:"op"`
		Nonce     string   `json:"nonce_hex"`
		Fields    []string `json:"fields,omitempty"`
		FieldsHex []string `json:"fields_hex,omitempty"`
		Challenge string   `json:"challenge_hex"`
	}
	var cases []opCase
	for _, c := range []struct {
		op     string
		fields []string
	}{
		{"put-item", []string{"github", "github.com", "me@example.com"}},
		{"delete-item", []string{"github"}},
		{"register", []string{"iPhone"}},
		{"set-policy", []string{"secret", "github", "enforce", "gh auth login --with-token", "gh api user"}},
	} {
		var fs [][]byte
		for _, f := range c.fields {
			fs = append(fs, []byte(f))
		}
		cases = append(cases, opCase{Op: c.op, Nonce: hex.EncodeToString(nonce), Fields: c.fields,
			Challenge: hex.EncodeToString(protocol.OpChallenge(c.op, nonce, fs...))})
	}
	credID := []byte(strings.Repeat("\xa1", 20))
	cases = append(cases, opCase{Op: "add-credential", Nonce: hex.EncodeToString(nonce),
		FieldsHex: []string{hex.EncodeToString(credID)},
		Challenge: hex.EncodeToString(protocol.OpChallenge("add-credential", nonce, credID))})
	return vectors{"rule": "SHA-256(lp('" + protocol.TagOp + "') || lp(op) || lp(nonce) || lp(field1) || ...). " +
		"fields are UTF-8 strings, fields_hex are bytes", "cases": cases}
}

func approveAndAllow() vectors {
	a, p := make([]byte, 32), make([]byte, 32)
	for i := range a {
		a[i], p[i] = byte(i), byte(32+i)
	}
	return vectors{
		"rule": "SHA-256(lp('" + protocol.TagApproveAndAllow + "') || lp(approve challenge) || lp(set-policy op challenge))",
		"cases": []map[string]string{{
			"approve_challenge_hex": hex.EncodeToString(a), "set_policy_challenge_hex": hex.EncodeToString(p),
			"challenge_hex": hex.EncodeToString(protocol.ApproveAndAllowChallenge(a, p)),
		}},
	}
}

var askCases = []struct{ id, name, prompt, command string }{
	{ids[0], "card-pin", "First two digits of the card PIN", "python3 scripts/fill_card_pin.py"},
	{ids[1], "otp", "SMS code from the bank ✓", `login --otp "$OFFCHAT_SECRET"`},
}

func askLabels(pub []byte) vectors {
	var cases []map[string]string
	for _, c := range askCases {
		cases = append(cases, map[string]string{
			"id": c.id, "name": c.name, "prompt": c.prompt, "command": c.command, "pubkey": protocol.B64(pub),
			"label_hex": hex.EncodeToString(protocol.AskOAEPLabel(c.id, c.name, c.prompt, c.command, pub)),
		})
	}
	return vectors{"rule": "lp('" + protocol.TagAskLabel + "') || lp(id) || lp(name) || lp(prompt) || lp(command) || lp(pubkey_der)", "cases": cases}
}

func encrypt(k *rsa.PrivateKey, label, plaintext []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, &k.PublicKey, plaintext, label)
}

func pkcs8(k *rsa.PrivateKey) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	return protocol.B64(der), err
}

func rsaVectors(keys map[int]*rsa.PrivateKey) (vectors, error) {
	var cases []map[string]any
	for _, c := range []struct {
		bits           int
		id, cmd, plain string
	}{
		{2048, ids[0], commands[0], "correct horse battery staple"},
		{2048, ids[1], commands[2], "pässwörd ✓ 🔑"},
		{2048, ids[0], commands[1], strings.Repeat("x", 190)}, // the maximum for a 2048-bit key
		{3072, ids[0], commands[0], "p@ss/w0rd=+"},
	} {
		k := keys[c.bits]
		pub, err := spki(&k.PublicKey)
		if err != nil {
			return nil, err
		}
		label := protocol.OAEPLabel(c.id, c.cmd, pub)
		ct, err := encrypt(k, label, []byte(c.plain))
		if err != nil {
			return nil, err
		}
		priv, err := pkcs8(k)
		if err != nil {
			return nil, err
		}
		cases = append(cases, map[string]any{
			"bits": c.bits, "id": c.id, "command": c.cmd, "pubkey": protocol.B64(pub), "private_key_pkcs8": priv,
			"label_hex": hex.EncodeToString(label), "ciphertext": protocol.B64(ct), "plaintext": c.plain,
			"must_fail_with_label_hex": hex.EncodeToString(flip(label)), "must_fail_with_command": c.cmd + " ",
		})
	}
	return vectors{"rule": "RSA-OAEP, hash SHA-256, MGF1 SHA-256, label as in label.json. Randomized, so vectors " +
		"are fixed ciphertext -> expected plaintext. Decrypting with must_fail_* must fail", "cases": cases}, nil
}

func rsaAskVectors(keys map[int]*rsa.PrivateKey) (vectors, error) {
	var cases []map[string]any
	for i, plain := range []string{"42", "123456"} {
		c := askCases[i]
		k := keys[[]int{2048, 3072}[i]]
		pub, err := spki(&k.PublicKey)
		if err != nil {
			return nil, err
		}
		label := protocol.AskOAEPLabel(c.id, c.name, c.prompt, c.command, pub)
		ct, err := encrypt(k, label, []byte(plain))
		if err != nil {
			return nil, err
		}
		priv, err := pkcs8(k)
		if err != nil {
			return nil, err
		}
		cases = append(cases, map[string]any{
			"bits": k.N.BitLen(), "id": c.id, "name": c.name, "prompt": c.prompt, "command": c.command,
			"pubkey": protocol.B64(pub), "private_key_pkcs8": priv, "label_hex": hex.EncodeToString(label),
			"ciphertext": protocol.B64(ct), "plaintext": plain, "must_fail_with_prompt": c.prompt + " ",
			"must_fail_with_secret_label_hex": hex.EncodeToString(protocol.OAEPLabel(c.id, c.command, pub)),
			"approve_challenge_hex":           hex.EncodeToString(protocol.ApproveAskChallenge(c.id, c.name, c.prompt, c.command, pub, ct)),
		})
	}
	return vectors{"rule": "RSA-OAEP as in rsa-oaep.json, with the label of label-ask.json. Decrypting with " +
		"must_fail_* must fail. approve_challenge = SHA-256(lp('" + protocol.TagApproveAsk + "') || lp(id) || lp(name) || " +
		"lp(prompt) || lp(command) || lp(pubkey_der) || lp(SHA-256(ciphertext)))", "cases": cases}, nil
}

func seq(start, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(start + i) //nolint:gosec // small fixed test sequences
	}
	return b
}

func gcmSeal(key, iv, plain, aad []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // fixed 32-byte keys
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return g.Seal(nil, iv, plain, aad)
}

// wrapKey derives the key that wraps the master key from a passkey's PRF output.
func wrapKey(prf []byte) []byte {
	k, err := hkdf.Key(sha256.New, prf, []byte(protocol.TagHKDFSalt), protocol.TagHKDFInfo, 32)
	if err != nil {
		panic(err)
	}
	return k
}

func vaultKeys() vectors {
	prf, master := seq(0, 32), seq(100, 32)
	credID := []byte(strings.Repeat("\xc0\xff\xee", 10))
	wrapIV, itemIV := seq(200, 12), seq(50, 12)
	wk := wrapKey(prf)
	item := map[string]string{"name": "github", "site": "github.com", "account": "me@example.com"}
	secret := "hunter2 ✓ geheim" //nolint:gosec // a published test vector, not a credential
	itemAAD := protocol.ItemAAD(item["name"], item["site"], item["account"])
	return vectors{
		"rule": "PRF input = SHA-256('" + protocol.TagPRFSalt + "'); wrap key = HKDF-SHA256(ikm=PRF output, salt='" +
			protocol.TagHKDFSalt + "', info='" + protocol.TagHKDFInfo + "', L=32); wrap = AES-256-GCM(wrap key, iv, master key, " +
			"AAD=lp('" + protocol.TagWrap + "')||lp(credential_id)); item = AES-256-GCM(master key, iv, UTF-8 secret, AAD=lp('" +
			protocol.TagItem + "')||lp(name)||lp(site)||lp(account)). Ciphertext hex includes the 16-byte tag",
		"prf_salt_hex":                hex.EncodeToString(protocol.PRFSalt()),
		"prf_output_hex":              hex.EncodeToString(prf),
		"wrap_key_hex":                hex.EncodeToString(wk),
		"master_key_hex":              hex.EncodeToString(master),
		"credential_id_hex":           hex.EncodeToString(credID),
		"wrap_aad_hex":                hex.EncodeToString(protocol.WrapAAD(credID)),
		"wrap_iv_hex":                 hex.EncodeToString(wrapIV),
		"wrapped_master_key_hex":      hex.EncodeToString(gcmSeal(wk, wrapIV, master, protocol.WrapAAD(credID))),
		"item":                        item,
		"item_aad_hex":                hex.EncodeToString(itemAAD),
		"item_iv_hex":                 hex.EncodeToString(itemIV),
		"item_plaintext":              secret,
		"item_ciphertext_hex":         hex.EncodeToString(gcmSeal(master, itemIV, []byte(secret), itemAAD)),
		"must_fail_item_with_account": "me@example.org",
	}
}
