# Design

## One product, four steps

| Step | What you run | Where you answer | What it adds |
|---|---|---|---|
| Local | `offchat ask` | a browser on this computer, or `offchat answer` | nothing to set up |
| Tunnel | `offchat ask --tunnel` | a phone or another device | answering away from the computer |
| Server | `offchat server` + `offchat setup` | one fixed HTTPS address | an inbox for every question, answers signed by a passkey |
| Vault | the same server | the same address | secrets stored encrypted, released with a Face ID; allowed-commands lists |

Every step uses the same answer page (`web/`, embedded in the binary) and the same
[protocol](../protocol/README.md); the server is an inbox first and a vault second.

## A question, end to end

```
offchat ask (agent's computer)                         answering device
──────────────────────────────                         ────────────────
one-time RSA key (memory only)
answer page + API on 127.0.0.1:<port>   ─ tunnel? ─▶   GET  approve?id=…#t=<token>
link printed on stderr ───────────── (person opens) ─▶ GET  api/requests/<id>   (Bearer <token>)
                                                       shows question + exact command
                                                       person types the value
                                                       RSA-OAEP(value, label(id, name, prompt, command, key))
                         ◀───────────────────────────  POST api/requests/<id>/approve {ciphertext}
decrypt with the label; close the page and the tunnel
run the command once, value in $OFFCHAT_SECRET or on stdin, masked in its output
```

`offchat answer` is a terminal client of the same API. It finds open questions through files in
`$XDG_STATE_HOME/offchat/pending` (mode 0600) that hold the local address and the access token.

## With a server

The server keeps requests in memory (5 minutes, at most 20 pending) and delivers each result once. Its
approver door serves the page and an API in which every change is signed by a registered passkey over a
challenge with a single-use nonce; its requester door serves offchat clients.

- **A question:** the page shows it, the person types the value, the page encrypts it to the requester's
  key, then the passkey signs a challenge that binds that ciphertext. Nothing is stored. If the vault
  does not exist yet, the link offers first-time setup (with the setup code) and the same sign-in that
  completes the setup signs the answer: two prompts in all.
- **A stored secret:** one passkey prompt signs the approval and evaluates PRF; the page unwraps the
  master key, decrypts that one item, encrypts it to the requester's key and uploads it.
- **Allowed-commands lists** (per secret or question, `enforce` or `warn`) live in the vault document. A
  strict list refuses other commands at the requester door and again at approval. "Also allow this
  command" adds the command with the approval's own signature, over a challenge that combines the
  approval and the list change.
- **First-time setup** needs the one-time code in the data directory, so the first passkey is the
  owner's. The page creates the passkey, a random master key, and wraps the key with the passkey's PRF
  output; the server stores only the wrapped key.

The vault is one JSON document with a revision; every change is a compare-and-swap, so concurrent writes
never lose an update. It is stored in a file, PostgreSQL or MongoDB. The audit log records every
request, approval, denial and change (never values or ciphertext); approvals are written before they
take effect.

## The page

Plain HTML, CSS and JavaScript modules with no build step and no external resources, under a strict CSP
(`default-src 'none'`). It uses relative URLs only, so a tunnel may serve it under a path prefix, and
renders untrusted text with `textContent`. Answer fields are text fields masked with CSS, so password
managers do not offer to save one-time values; `--digits` uses `autocomplete="one-time-code"` so iOS
offers codes from Messages.

## Design decisions

- **Questions first.** Most people need to hand an agent one value now and then, without setting
  anything up; a vault is for those who do it often. So `offchat ask` works with nothing but the binary,
  and the server is an optional next step.
- **One Go binary.** `brew install` or `curl | sh` and it works; no runtime to install. The server is the
  same binary, so a VPS needs nothing else either.
- **Local by default, tunnels on request.** Nothing leaves the computer unless asked. Tunnel providers are
  pluggable, because people already have one (Cloudflare, Tailscale, ngrok).
- **An access token in the link, not a passkey, without a server.** There is no vault to protect and no
  passkey to sign with; the token keeps other users of the computer and strangers out, and the value is
  encrypted end to end either way. With a server, answers are always signed: its address is public and
  long-lived.
- **askpass.** `sudo -A` and `ssh` already know how to ask a helper for a password; offchat-askpass makes
  them ask a person without any instructions for the agent.
- **Exact matching in allowed-commands lists.** The server cannot know whether a string runs as argv or
  through a shell, so a prefix would also allow `allowed ; something else`.

## Compatibility

| Answering with | Result |
|---|---|
| any current browser, for a question without a server | works (no passkey involved) |
| iPhone (iOS), Chrome, passkey in Apple Passwords | works: setup, secrets, approve, deny, questions, allowed-commands lists; no offer to save typed values |
| Mac (macOS), Safari, the same passkey synced through iCloud | works: the same PRF output, so the vault opens on both |
| Chromium with a virtual authenticator | works: tested on every commit |
| another device by QR code (hybrid) | not supported for the vault: reported to give a different PRF output |
