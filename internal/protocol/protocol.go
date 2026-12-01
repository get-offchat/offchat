// Package protocol holds offchat's byte-level rules: the RSA-OAEP labels that bind an answer or a
// secret to one request and one command, the challenges a passkey signs, the AES-GCM associated data
// of the vault, and the validation of names, prompts and commands.
//
// The approval page implements the same rules in web/js/formats.js. Both are checked against
// protocol/vectors/. The normative description is protocol/README.md.
package protocol

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Purpose tags. Changing one is a breaking change of the protocol.
const (
	TagLabel           = "offchat/oaep-label/v1"
	TagAskLabel        = "offchat/oaep-label/ask/v1"
	TagApprove         = "offchat/approve/v1"
	TagApproveAsk      = "offchat/approve-ask/v1"
	TagApproveAndAllow = "offchat/approve-and-allow/v1"
	TagOp              = "offchat/op/v1"
	TagItem            = "offchat/item/v1"
	TagWrap            = "offchat/wrap/v1"
	TagPRFSalt         = "offchat/prf-salt/v1"
	TagHKDFSalt        = "offchat/hkdf-salt/v1"
	TagHKDFInfo        = "offchat/wrap-key/v1"
)

// Limits shared by the CLI, the server and the approval page.
const (
	MaxCommandBytes   = 4096
	MaxMetaChars      = 200 // site, account and a question's prompt, in code points
	MaxAnswerBytes    = 256
	MinRSABits        = 2048
	MaxRSABits        = 4096
	MaxPolicyCommands = 20
)

var (
	// NameRE matches secret and question names.
	NameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	// RequestIDRE matches request ids: 128 random bits in base64url.
	RequestIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
)

// LP is the length-prefixed encoding u32be(len(x)) || x.
func LP(x []byte) []byte {
	out := make([]byte, 4, 4+len(x))
	binary.BigEndian.PutUint32(out, uint32(len(x))) //nolint:gosec // inputs are far below 4 GiB
	return append(out, x...)
}

// Concat length-prefixes each field and joins them.
func Concat(fields ...[]byte) []byte {
	var out []byte
	for _, f := range fields {
		out = append(out, LP(f)...)
	}
	return out
}

func sum(fields ...[]byte) []byte {
	h := sha256.Sum256(Concat(fields...))
	return h[:]
}

// OAEPLabel binds a released secret to one request, one command and one requester key.
func OAEPLabel(id, command string, pubkeyDER []byte) []byte {
	return Concat([]byte(TagLabel), []byte(id), []byte(command), pubkeyDER)
}

// AskOAEPLabel binds a typed answer to one request, its question, one command and one requester key.
func AskOAEPLabel(id, name, prompt, command string, pubkeyDER []byte) []byte {
	return Concat([]byte(TagAskLabel), []byte(id), []byte(name), []byte(prompt), []byte(command), pubkeyDER)
}

// ApproveChallenge is what a passkey signs to release a stored secret.
func ApproveChallenge(id, secret, command string, pubkeyDER []byte) []byte {
	return sum([]byte(TagApprove), []byte(id), []byte(secret), []byte(command), pubkeyDER)
}

// ApproveAskChallenge is what a passkey signs to send a typed answer; it binds the ciphertext.
func ApproveAskChallenge(id, name, prompt, command string, pubkeyDER, ciphertext []byte) []byte {
	ct := sha256.Sum256(ciphertext)
	return sum([]byte(TagApproveAsk), []byte(id), []byte(name), []byte(prompt), []byte(command), pubkeyDER, ct[:])
}

// ApproveAndAllowChallenge lets one signature approve a request and add its command to an allowed list.
func ApproveAndAllowChallenge(approve, setPolicy []byte) []byte {
	return sum([]byte(TagApproveAndAllow), approve, setPolicy)
}

// OpChallenge is what a passkey signs for a vault operation, with a single-use nonce.
func OpChallenge(op string, nonce []byte, fields ...[]byte) []byte {
	return sum(append([][]byte{[]byte(TagOp), []byte(op), nonce}, fields...)...)
}

// ItemAAD is the AES-GCM associated data of a vault item.
func ItemAAD(name, site, account string) []byte {
	return Concat([]byte(TagItem), []byte(name), []byte(site), []byte(account))
}

// WrapAAD is the AES-GCM associated data of the master key wrapped for one passkey.
func WrapAAD(credentialID []byte) []byte {
	return Concat([]byte(TagWrap), credentialID)
}

// PRFSalt is the fixed PRF input every passkey is asked to evaluate.
func PRFSalt() []byte {
	h := sha256.Sum256([]byte(TagPRFSalt))
	return h[:]
}

// B64 encodes base64url without padding.
func B64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

var b64RE = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)

// ErrNotBase64URL is returned for anything that is not unpadded base64url.
var ErrNotBase64URL = errors.New("not base64url")

// UnB64 decodes base64url without padding, strictly.
func UnB64(s string) ([]byte, error) {
	if !b64RE.MatchString(s) || len(s)%4 == 1 {
		return nil, ErrNotBase64URL
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, ErrNotBase64URL
	}
	return b, nil
}

// HasForbiddenChars reports characters that could disguise what the approver sees: controls (Cc),
// format characters such as bidi marks and zero-width characters (Cf), surrogates (Cs) and
// line/paragraph separators (Zl, Zp). Invalid UTF-8 counts as forbidden.
func HasForbiddenChars(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Cs, unicode.Zl, unicode.Zp) {
			return true
		}
	}
	return false
}

// ValidateCommand returns why a command is not acceptable, or nil.
func ValidateCommand(command string) error {
	if HasForbiddenChars(command) {
		return errors.New("command must not contain control, format (bidi, zero-width) or separator characters")
	}
	if n := len(command); n < 1 || n > MaxCommandBytes {
		return fmt.Errorf("command must be 1-%d UTF-8 bytes", MaxCommandBytes)
	}
	return nil
}

// ValidateMeta checks a site, an account or a question's prompt (field names it in the message).
// Empty values are allowed for site and account; use ValidatePrompt for prompts.
func ValidateMeta(value, field string) error {
	if utf8.RuneCountInString(value) > MaxMetaChars {
		return fmt.Errorf("%s must be at most %d characters", field, MaxMetaChars)
	}
	if HasForbiddenChars(value) {
		return fmt.Errorf("%s must not contain control, format or separator characters", field)
	}
	return nil
}

// ValidatePrompt checks a question's prompt: like ValidateMeta, but not blank.
func ValidatePrompt(prompt string) error {
	if strings.TrimSpace(prompt) == "" {
		return errors.New("prompt must not be empty")
	}
	return ValidateMeta(prompt, "prompt")
}

// MaxOAEPPlaintext is the largest RSA-OAEP(SHA-256) plaintext for a modulus of the given size.
func MaxOAEPPlaintext(modulusBytes int) int { return modulusBytes - 2*sha256.Size - 2 }
