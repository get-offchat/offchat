package protocol_test

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/get-offchat/offchat/internal/protocol"
)

func load(t *testing.T, name string, v any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "protocol", "vectors", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := protocol.UnB64(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func privateKey(t *testing.T, pkcs8 string) *rsa.PrivateKey {
	t.Helper()
	k, err := x509.ParsePKCS8PrivateKey(unb64(t, pkcs8))
	if err != nil {
		t.Fatal(err)
	}
	return k.(*rsa.PrivateKey)
}

func decrypt(k *rsa.PrivateKey, ct, label []byte) ([]byte, error) {
	return rsa.DecryptOAEP(sha256.New(), nil, k, ct, label)
}

func TestLabels(t *testing.T) {
	var f struct {
		Cases []struct {
			ID, Command, Pubkey string
			LabelHex            string `json:"label_hex"`
		}
	}
	load(t, "label.json", &f)
	for _, c := range f.Cases {
		if got := hex.EncodeToString(protocol.OAEPLabel(c.ID, c.Command, unb64(t, c.Pubkey))); got != c.LabelHex {
			t.Errorf("label for %q differs", c.Command)
		}
	}
}

func TestChallenges(t *testing.T) {
	var approve struct {
		Cases []struct {
			ID, Secret, Command, Pubkey string
			ChallengeHex                string `json:"challenge_hex"`
		}
	}
	load(t, "approve-challenge.json", &approve)
	for _, c := range approve.Cases {
		got := protocol.ApproveChallenge(c.ID, c.Secret, c.Command, unb64(t, c.Pubkey))
		if hex.EncodeToString(got) != c.ChallengeHex {
			t.Errorf("approve challenge for %q differs", c.Secret)
		}
	}

	var op struct {
		Cases []struct {
			Op           string
			NonceHex     string   `json:"nonce_hex"`
			Fields       []string `json:"fields"`
			FieldsHex    []string `json:"fields_hex"`
			ChallengeHex string   `json:"challenge_hex"`
		}
	}
	load(t, "op-challenge.json", &op)
	for _, c := range op.Cases {
		var fields [][]byte
		for _, f := range c.Fields {
			fields = append(fields, []byte(f))
		}
		for _, f := range c.FieldsHex {
			fields = append(fields, unhex(t, f))
		}
		if hex.EncodeToString(protocol.OpChallenge(c.Op, unhex(t, c.NonceHex), fields...)) != c.ChallengeHex {
			t.Errorf("op challenge %q differs", c.Op)
		}
	}

	var aa struct {
		Cases []struct {
			Approve   string `json:"approve_challenge_hex"`
			SetPolicy string `json:"set_policy_challenge_hex"`
			Challenge string `json:"challenge_hex"`
		}
	}
	load(t, "approve-and-allow.json", &aa)
	for _, c := range aa.Cases {
		if hex.EncodeToString(protocol.ApproveAndAllowChallenge(unhex(t, c.Approve), unhex(t, c.SetPolicy))) != c.Challenge {
			t.Error("approve-and-allow challenge differs")
		}
	}
}

func TestRSAOAEP(t *testing.T) {
	var f struct {
		Cases []struct {
			ID, Command, Pubkey, Ciphertext, Plaintext string
			PrivateKey                                 string `json:"private_key_pkcs8"`
			LabelHex                                   string `json:"label_hex"`
			FailLabelHex                               string `json:"must_fail_with_label_hex"`
			FailCommand                                string `json:"must_fail_with_command"`
		}
	}
	load(t, "rsa-oaep.json", &f)
	for _, c := range f.Cases {
		k, pub, ct := privateKey(t, c.PrivateKey), unb64(t, c.Pubkey), unb64(t, c.Ciphertext)
		label := protocol.OAEPLabel(c.ID, c.Command, pub)
		if hex.EncodeToString(label) != c.LabelHex {
			t.Fatalf("label differs for %q", c.Command)
		}
		pt, err := decrypt(k, ct, label)
		if err != nil || string(pt) != c.Plaintext {
			t.Errorf("decrypt %q: %v", c.Command, err)
		}
		if _, err := decrypt(k, ct, unhex(t, c.FailLabelHex)); err == nil {
			t.Error("a changed label must not decrypt")
		}
		if _, err := decrypt(k, ct, protocol.OAEPLabel(c.ID, c.FailCommand, pub)); err == nil {
			t.Error("a changed command must not decrypt")
		}
	}
}

func TestAsk(t *testing.T) {
	var f struct {
		Cases []struct {
			ID, Name, Prompt, Command, Pubkey, Ciphertext, Plaintext string
			PrivateKey                                               string `json:"private_key_pkcs8"`
			LabelHex                                                 string `json:"label_hex"`
			FailPrompt                                               string `json:"must_fail_with_prompt"`
			FailSecretLabel                                          string `json:"must_fail_with_secret_label_hex"`
			ApproveChallenge                                         string `json:"approve_challenge_hex"`
		}
	}
	load(t, "rsa-oaep-ask.json", &f)
	for _, c := range f.Cases {
		k, pub, ct := privateKey(t, c.PrivateKey), unb64(t, c.Pubkey), unb64(t, c.Ciphertext)
		label := protocol.AskOAEPLabel(c.ID, c.Name, c.Prompt, c.Command, pub)
		if hex.EncodeToString(label) != c.LabelHex {
			t.Fatalf("ask label differs for %q", c.Name)
		}
		if pt, err := decrypt(k, ct, label); err != nil || string(pt) != c.Plaintext {
			t.Errorf("decrypt %q: %v", c.Name, err)
		}
		for _, bad := range [][]byte{
			protocol.AskOAEPLabel(c.ID, c.Name, c.FailPrompt, c.Command, pub),
			unhex(t, c.FailSecretLabel),
		} {
			if _, err := decrypt(k, ct, bad); err == nil {
				t.Error("an answer must not decrypt under another label")
			}
		}
		if hex.EncodeToString(protocol.ApproveAskChallenge(c.ID, c.Name, c.Prompt, c.Command, pub, ct)) != c.ApproveChallenge {
			t.Error("approve-ask challenge differs")
		}
	}
}

func TestLengthPrefixPreventsAmbiguity(t *testing.T) {
	a := protocol.OAEPLabel("a", "b c", []byte("d"))
	b := protocol.OAEPLabel("a b", "c", []byte("d"))
	if bytes.Equal(a, b) {
		t.Fatal("fields must not run together")
	}
}

func TestValidation(t *testing.T) {
	tests := []struct {
		name    string
		command string
		ok      bool
	}{
		{"plain", "gh auth login --with-token", true},
		{"unicode", "login --site bücher.example ✓", true},
		{"empty", "", false},
		{"newline", "a\nb", false},
		{"tab", "a\tb", false},
		{"bidi override", "a\u202eb", false},
		{"zero width", "a\u200bb", false},
		{"line separator", "a\u2028b", false},
		{"invalid utf-8", "a\xffb", false},
		{"too long", strings.Repeat("x", protocol.MaxCommandBytes+1), false},
		{"longest", strings.Repeat("x", protocol.MaxCommandBytes), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := protocol.ValidateCommand(tt.command); (err == nil) != tt.ok {
				t.Errorf("ValidateCommand(%q) = %v", tt.command, err)
			}
		})
	}
	for prompt, ok := range map[string]bool{
		"SMS code ✓":             true,
		" ":                      false,
		"":                       false,
		"a\nb":                   false,
		strings.Repeat("🔑", 200): true, // counted in code points, as on the page
		strings.Repeat("🔑", 201): false,
	} {
		if err := protocol.ValidatePrompt(prompt); (err == nil) != ok {
			t.Errorf("ValidatePrompt(%q) = %v", prompt, err)
		}
	}
}

func TestBase64URL(t *testing.T) {
	for _, s := range []string{"a+b/", "abc=", "a"} {
		if _, err := protocol.UnB64(s); err == nil {
			t.Errorf("UnB64(%q) should fail", s)
		}
	}
	b := []byte{0, 1, 2, 250, 251, 252}
	if got, err := protocol.UnB64(protocol.B64(b)); err != nil || !bytes.Equal(got, b) {
		t.Error("round trip failed")
	}
}

func TestShellJoin(t *testing.T) {
	for argv, want := range map[string]string{
		"gh|auth|login":             "gh auth login",
		"python3|-c|print('x')":     `python3 -c 'print('"'"'x'"'"')'`,
		"a b|c":                     "'a b' c",
		"echo|$HOME":                "echo '$HOME'",
		"x|":                        "x ''",
		"curl|-u|me:pw@example.com": "curl -u me:pw@example.com",
	} {
		if got := protocol.ShellJoin(strings.Split(argv, "|")); got != want {
			t.Errorf("ShellJoin(%q) = %s, want %s", argv, got, want)
		}
	}
}
