# offchat protocol, v1

How a value gets from the person who answers to the one command that needs it. This is a public
contract: other requesters and answering clients can be written against it, and checked against the
[test vectors](vectors). The words MUST, MUST NOT and SHOULD are used as in RFC 2119.

Two parties talk through an **answer page** and its API:

| Where the page is served | Who serves it | Who may answer | Specified in |
|---|---|---|---|
| Local or through a tunnel (`offchat ask`) | the offchat process that asks | whoever has the link's access token | section 3 |
| A self-hosted server (`offchat server`) | the server | a registered passkey | section 4, [openapi/requester.yaml](openapi/requester.yaml), [openapi/approver.yaml](openapi/approver.yaml) |

In both cases the value is encrypted on the answering device to a one-time RSA key of the requester,
under a label that binds the request and the command (section 2). The page, the server and any tunnel
in between only ever see ciphertext.

## 1. Encoding

- `lp(x) = u32be(len(x)) || x`: length in bytes, 4-byte big-endian, then the bytes.
- Strings are UTF-8. Binary values in JSON are base64url without padding.
- Names (`name`, `secret`): `^[A-Za-z0-9._-]{1,64}$`.
- `command`: the command exactly as it will be shown and run, 1–4096 UTF-8 bytes, with no character in
  the Unicode categories Cc (controls: no line breaks or tabs), Cf (format: bidi marks, zero-width
  characters), Cs, Zl or Zp. The approver sees it in full.
- `prompt` (a question): 1–200 characters (code points), not blank, the same character rules.
- An answer is 1–256 bytes and fits the requester key (RSA-OAEP-SHA256 carries modulus bytes − 66).

## 2. Cryptography

### 2.1 One-time key

A requester MUST generate a fresh RSA key pair for every request (2048–4096 bits, a multiple of 8;
3072 recommended; exponent 65537), keep the private key in memory only, and discard it after use.

### 2.2 RSA-OAEP

SHA-256 and MGF1 with SHA-256 (WebCrypto `{name: "RSA-OAEP", hash: "SHA-256"}`), with one of these labels:

```
secret: lp("offchat/oaep-label/v1")     || lp(id) || lp(command) || lp(pubkey_der)
answer: lp("offchat/oaep-label/ask/v1") || lp(id) || lp(name) || lp(prompt) || lp(command) || lp(pubkey_der)
```

`pubkey_der` is the raw SPKI DER of the requester key. A ciphertext decrypts only for the exact request,
question and command (no normalisation: one differing byte fails), and an answer can never pass for a
secret or the reverse. A requester MUST run exactly the command it used for decryption.

### 2.3 What a passkey signs (server only)

WebAuthn assertions with user verification, over challenges built the same way:

```
approve a secret: SHA-256(lp("offchat/approve/v1")     || lp(id) || lp(secret) || lp(command) || lp(pubkey_der))
send an answer:   SHA-256(lp("offchat/approve-ask/v1") || lp(id) || lp(name) || lp(prompt) || lp(command)
                          || lp(pubkey_der) || lp(SHA-256(ciphertext)))
vault operation:  SHA-256(lp("offchat/op/v1") || lp(op) || lp(nonce) || lp(field1) || ...)
approve and allow its command:
                  SHA-256(lp("offchat/approve-and-allow/v1") || lp(approve challenge) || lp(set-policy challenge))
```

The vault's master key is wrapped per passkey with a key derived from the passkey's PRF output
(PRF input `SHA-256("offchat/prf-salt/v1")`, HKDF-SHA256 with salt `offchat/hkdf-salt/v1` and info
`offchat/wrap-key/v1`); items are AES-256-GCM under the master key with associated data
`lp("offchat/item/v1") || lp(name) || lp(site) || lp(account)`. See [keys.json](vectors/keys.json).

## 3. The answer page of `offchat ask`

`offchat ask` serves the page and this API on loopback, and through a tunnel if asked. The link is
`<base>/approve?id=<id>#t=<token>`; `<base>` may carry a path prefix (a tunnel mount), so the page uses
relative URLs only. The access token travels in the fragment, which browsers do not send to servers,
and every API call carries it as `Authorization: Bearer <token>`.

| Call | Answer |
|---|---|
| `GET api/state` | `{"mode": "direct", "initialized": false, ...}`: no vault, no passkey |
| `GET api/requests/<id>` | the question: `id`, `kind: "ask"`, `name`, `prompt`, `input`, `command`, `pubkey`, `created_at`, `expires_at`, `expires_in`, `status` |
| `POST api/requests/<id>/approve` `{"ciphertext"}` | `200`; the answer, encrypted under the answer label (2.2) |
| `POST api/requests/<id>/deny` `{}` | `200` |

Errors are `{"error", "message"}`: `401 unauthorized` (no or wrong token), `400 bad_ciphertext` (not
encrypted for this question), `409 not_pending`, `404 not_found`. Only the first answer counts.
`offchat answer` is a terminal client of the same API; it finds open questions in
`$XDG_STATE_HOME/offchat/pending/` (mode 0600, readable by their owner only).

## 4. A self-hosted server

### 4.1 Requester API (requester door, port 8741)

- The `Host` header MUST name a host the server accepts (loopback, or one in `--requester-hosts`).
- Bodies MUST be `application/json`, at most 64 KiB.
- Every call MUST carry the requester token (`Authorization: Bearer <token>`) unless the server runs
  with requester authentication off. The token only limits who can create requests; nothing is released
  without a passkey.

`POST /requests` creates a request for a stored secret or a question:

```json
{"secret": "github", "command": "gh auth login --with-token", "pubkey": "MIIBojANBgkqhkiG9w0BAQEFAAOCAY8A"}
{"kind": "ask", "name": "otp", "prompt": "SMS code from the bank", "input": "digits",
 "command": "python3 login.py --otp-stdin", "pubkey": "MIIBojANBgkqhkiG9w0BAQEFAAOCAY8A"}
```

`201` returns `{"id", "approve_url", "expires_at"}`. Requests expire 5 minutes after creation, approved
or not. `id` is 128 random bits in base64url (22 characters). A question does not need the vault to
exist: the page then offers first-time setup, because answers are signed with a passkey.

`GET /requests/<id>?wait=N` (0–30 seconds) long-polls and answers `{"status": "pending"}`,
`{"status": "approved", "ciphertext"}` (exactly once; later calls get `410 consumed`), `{"status":
"denied"}` or `{"status": "expired"}`.

`GET /secrets` lists the vault's items (names and metadata, never values).

Error codes are stable: `bad_request`, `unauthorized`, `invalid_secret_name`, `invalid_command`,
`invalid_prompt`, `invalid_pubkey`, `key_too_small`, `command_not_allowed` (403: an allowed-commands
list refused the command; do not retry with another command without asking), `unknown_secret`,
`not_found`, `vault_not_initialized`, `consumed`, `length_required`, `payload_too_large`,
`unsupported_media_type`, `bad_host`, `too_many_pending`, `method_not_allowed`.

### 4.2 Approver API (approver door, port 8740)

Internal to the bundled page; see [openapi/approver.yaml](openapi/approver.yaml). Every change needs a
passkey signature over a challenge with a single-use nonce (2.3); POSTs must carry the server's `Origin`.

## 5. Test vectors

| File | Content |
|---|---|
| `label.json`, `label-ask.json` | inputs → label bytes |
| `rsa-oaep.json`, `rsa-oaep-ask.json` | fixed key, label and ciphertext → plaintext; a changed label must fail; the answer's signed challenge |
| `approve-challenge.json`, `op-challenge.json`, `approve-and-allow.json` | challenges |
| `keys.json` | PRF → HKDF → master key wrapping → item encryption |
| `test-keys.json` | the public test keys the RSA vectors use: never use them for anything else |

RSA-OAEP is randomized, so its vectors are "this ciphertext decrypts to that plaintext". Go
(`internal/protocol`) and the page (`web/js/formats.js`) are both checked against these files;
`make vectors` regenerates them after a rule change.

## 6. Versioning

This is v1. Changing a purpose tag (`offchat/.../v1`) or the meaning of a field is a breaking change.
