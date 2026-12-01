package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	offprotocol "github.com/get-offchat/offchat/internal/protocol"
)

// The server checks the challenge, origin, RP ID hash, user presence and verification, the signature
// and the signature counter. PRF output is an unsigned client value the server never sees; the page
// refuses passkeys without PRF when they are created.

var credentialParams = []protocol.CredentialParameter{
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgEdDSA},
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgRS256},
}

func errWebAuthn(format string, args ...any) error {
	return apiErr(http.StatusBadRequest, "invalid_webauthn", format, args...)
}

// verifyRegistration checks a newly created passkey against challenge and returns it, ready to store.
func verifyRegistration(registration json.RawMessage, challenge []byte, rpID, origin, name string, wrapped Wrapped) (Credential, error) {
	parsed, err := protocol.ParseCredentialCreationResponseBytes(registration)
	if err != nil {
		return Credential{}, errWebAuthn("malformed registration: %v", err)
	}
	if _, err := parsed.Verify(offprotocol.B64(challenge), rpID, []string{origin}, nil, nil,
		protocol.TopOriginExplicitVerificationMode, false, true, true, nil, credentialParams,
		protocol.AttestationPolicy{}, protocol.SignaturePolicy{}); err != nil {
		return Credential{}, errWebAuthn("registration verification failed: %v", err)
	}
	auth := parsed.Response.AttestationObject.AuthData
	return Credential{
		ID:               offprotocol.B64(auth.AttData.CredentialID),
		Name:             name,
		PublicKey:        offprotocol.B64(auth.AttData.CredentialPublicKey),
		SignCount:        auth.Counter,
		AAGUID:           formatAAGUID(auth.AttData.AAGUID),
		WrappedMasterKey: wrapped,
	}, nil
}

func formatAAGUID(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// verifyAssertion checks a signature over challenge by a passkey registered in doc (and in allowed, if
// given). It returns the audit fields and the signer with its new counter; pass the signer to the vault
// change so the counter is stored in the same save.
func verifyAssertion(doc *Document, assertion json.RawMessage, challenge []byte, rpID, origin string, allowed []string) (fields, *signer, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(assertion)
	if err != nil {
		return nil, nil, errWebAuthn("malformed assertion: %v", err)
	}
	id := offprotocol.B64(parsed.RawID)
	i := slices.IndexFunc(doc.Credentials, func(c Credential) bool { return c.ID == id })
	if i < 0 || (allowed != nil && !slices.Contains(allowed, id)) {
		return nil, nil, apiErr(http.StatusForbidden, "unknown_credential", "this passkey is not registered")
	}
	cred := doc.Credentials[i]
	key, err := offprotocol.UnB64(cred.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	if err := parsed.Verify(offprotocol.B64(challenge), rpID, "", []string{origin}, nil, nil,
		protocol.TopOriginExplicitVerificationMode, false, true, true, key, protocol.SignaturePolicy{}); err != nil {
		return nil, nil, errWebAuthn("assertion verification failed: %v", err)
	}
	var raw struct {
		Response struct {
			AuthenticatorData string `json:"authenticatorData"`
			ClientDataJSON    string `json:"clientDataJSON"`
			Signature         string `json:"signature"`
		} `json:"response"`
	}
	_ = json.Unmarshal(assertion, &raw)
	audit := fields{
		"credential_id": cred.ID, "credential_name": cred.Name,
		"authenticator_data": raw.Response.AuthenticatorData, "client_data_json": raw.Response.ClientDataJSON,
		"signature": raw.Response.Signature,
	}
	return audit, &signer{id: cred.ID, count: parsed.Response.AuthenticatorData.Counter}, nil
}
