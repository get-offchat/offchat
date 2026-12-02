package protocol

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Question is a value a person is asked to type, for one command.
type Question struct {
	Name    string // names the question (audit log, allowed-commands lists); NameRE
	Prompt  string // shown to the person, quoted as the requester's
	Input   string // "text" or "digits"
	Command string // the command that receives the answer, exactly as it will run
}

// Validate checks the question against the protocol's rules.
func (q Question) Validate() error {
	if !NameRE.MatchString(q.Name) {
		return fmt.Errorf("name must match %s", NameRE)
	}
	if err := ValidatePrompt(q.Prompt); err != nil {
		return err
	}
	if q.Input != "text" && q.Input != "digits" {
		return errors.New(`input must be "text" or "digits"`)
	}
	return ValidateCommand(q.Command)
}

// RequestView is a request as the page sees it (GET api/requests/<id>), from either kind of server.
type RequestView struct {
	ID        string      `json:"id"`
	Kind      string      `json:"kind"` // "secret" or "ask"
	Secret    string      `json:"secret,omitempty"`
	Name      string      `json:"name,omitempty"`
	Prompt    string      `json:"prompt,omitempty"`
	Input     string      `json:"input,omitempty"`
	Command   string      `json:"command"`
	Pubkey    string      `json:"pubkey"`
	CreatedAt string      `json:"created_at"`
	ExpiresAt string      `json:"expires_at"`
	ExpiresIn int         `json:"expires_in"` // seconds, by the server's clock, so pages never use the device's
	Status    string      `json:"status"`
	Item      *ItemView   `json:"item"`   // kind "secret" on a server
	Policy    *PolicyView `json:"policy"` // its allowed-commands list, if any
}

// ItemView is the encrypted vault item a secret request is for.
type ItemView struct {
	Name    string `json:"name"`
	Site    string `json:"site"`
	Account string `json:"account"`
	IV      string `json:"iv"`
	CT      string `json:"ct"`
}

// PolicyView is an allowed-commands list as the page sees it.
type PolicyView struct {
	Mode     string   `json:"mode"`
	Commands []string `json:"commands"`
}

// ExpiresIn is the remaining lifetime in whole seconds, never negative.
func ExpiresIn(expires, now time.Time) int {
	return max(0, int(expires.Sub(now).Round(time.Second).Seconds()))
}

// ISOTime formats t as the protocol's timestamps: UTC, whole seconds, "Z".
func ISOTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// RandomBytes returns n bytes from crypto/rand.
func RandomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand.Read never fails on supported platforms
	return b
}

// ParseRequesterKey accepts a requester's RSA SPKI key: 2048-4096 bits, a multiple of 8, exponent 65537.
func ParseRequesterKey(der []byte) (*rsa.PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, errors.New("pubkey is not a SPKI DER public key")
	}
	pub, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("pubkey is not an RSA key")
	}
	switch bits := pub.N.BitLen(); {
	case bits < MinRSABits:
		return nil, ErrKeyTooSmall
	case bits > MaxRSABits || bits%8 != 0:
		return nil, fmt.Errorf("RSA key must be at most %d bits and a multiple of 8", MaxRSABits)
	case pub.E != 65537:
		return nil, errors.New("RSA public exponent must be 65537")
	}
	return pub, nil
}

// ErrKeyTooSmall is the one key error with its own error code (key_too_small).
var ErrKeyTooSmall = fmt.Errorf("RSA key must be at least %d bits", MinRSABits)

var shellSafeRE = regexp.MustCompile(`^[A-Za-z0-9@%+=:,./_-]+$`)

// ShellQuote quotes s for a POSIX shell, like Python's shlex.quote.
func ShellQuote(s string) string {
	if shellSafeRE.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// ShellJoin quotes argv for a POSIX shell, like Python's shlex.join: the approver reads it as one line.
func ShellJoin(argv []string) string {
	quoted := make([]string, len(argv))
	for i, a := range argv {
		quoted[i] = ShellQuote(a)
	}
	return strings.Join(quoted, " ")
}
