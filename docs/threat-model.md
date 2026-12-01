# Threat model

## What offchat is for

Keeping a value that a person gives to one command **out of the agent's conversation**: out of its
transcript, its context window, its memory and the logs around it. The command itself receives the
value; offchat does not protect it from that command.

What is protected:

- **The value on its way.** It is encrypted on the answering device to a one-time key that only the
  waiting offchat process holds, under a label that binds the request, the question and the command. A
  tunnel, a server or a proxy in between sees ciphertext.
- **With a server, the vault.** Stored secrets are encrypted with a master key that is wrapped per passkey
  with the passkey's PRF output. PRF output never leaves the approver's browser: if it leaked once, every
  secret could be decrypted without approval from then on. Without an approval by a registered passkey,
  nobody can decrypt a stored secret: not the requester, not the server, not whoever holds its storage.

## Actors

| Actor | Assumed capabilities |
|---|---|
| Requester (an AI agent) | Runs `offchat` and any other command its account may run. Sees what `offchat` prints (the link). |
| Someone with the link | Can open the answer page while the question is open. |
| Network and tunnel providers | See and may change traffic they terminate TLS for. |
| Storage holder (server) | Reads, maybe writes, the vault document and audit log: a backup, a DBA, a leaked dump. |
| Approver | Holds the passkeys (server) and decides. |
| Operator (server) | Runs the server, the page and the HTTPS proxy. |

**Trusted:** the answering device, its browser and passkey provider; the operator; whoever serves the
page to the answering device (see below).

## Questions without a server (`offchat ask`)

| Attack | Defence |
|---|---|
| Read the value on the way (tunnel, network) | Encrypted in the browser to the one-time key; RSA-OAEP label binds request, question and command |
| Answer someone else's question | Every API call needs the request's access token, carried in the link's `#` part (never sent to servers or proxy logs) and in a 0600 file for `offchat answer`; a stranger on the same computer cannot read either |
| Reuse an answer for another request or command, or pass it off as a stored secret | The label covers id, name, prompt, command and key, with its own purpose tag |
| Phish for a value with a misleading question | The question is shown quoted as the requester's, with the full command and a fixed warning; it follows the command's character rules |
| Hide or reorder text in the command | Control, format (bidi, zero-width), surrogate and separator characters are rejected by offchat and again by the page; the page shows the whole command |
| Leave the value in logs by accident | Masked in the command's output when that output is not a terminal (as is and URL-encoded) |
| Load attacker code into the page | No external resources; CSP `script-src 'self'`; untrusted text rendered with `textContent` |

**Who can answer.** Whoever has the link can answer first. They cannot learn the real value (they never
see it), but the command would run with theirs. The requester itself has the link; it gains nothing by
answering its own question.

**Who serves the page.** The answering device runs the page it is given. A tunnel that terminates TLS
could change that page and read what is typed: a Cloudflare quick tunnel does; Tailscale Serve and Funnel
end TLS on your own computer.
For the most sensitive values answer locally, over Tailscale Serve, or on your own server.

## With a server

### Deployment requirement

> The server, the approval page and the HTTPS reverse proxy in front of it must run where the requester
> cannot change them.

Anyone who can change the page on the approval origin can ask the approver's passkey for PRF output and
exfiltrate it the next time the approver says yes; the same holds for whoever controls the proxy, the TLS
certificate or the DNS name. A separate machine from the agents is simplest
([server.md](server.md#same-machine-as-the-agents) has the alternative).

### Attacks and defences

| Attack | Defence |
|---|---|
| Steal the vault document or a backup | Ciphertext and metadata only; the master key is wrapped per passkey and PRF output never reaches the server |
| Set the vault up first with an attacker's passkey | Setup needs a one-time code that is readable only from the server's data directory |
| Change the vault through the approver API | Every change needs a signature (with user verification) by a registered passkey over a challenge with a single-use nonce and the operation's content |
| Answer a question with a value of one's choosing | Answers are signed by a registered passkey over a challenge that binds the ciphertext |
| Replay an approval for another request | Challenges cover id, name, command and key; ids are random and single-use |
| Edit storage to move item ciphertext or change the shown site or account | Item AAD covers name, site and account; decryption fails in the browser |
| Collect a secret twice | Delivered once, then deleted; later reads return 410 |
| Drive a browser against the requester door (CSRF, DNS rebinding) | `Host` allow-list, JSON-only bodies, no CORS, requester token |
| Flood the approver with requests | Requester token (on by default), at most 20 pending |
| Ask for a secret with a harmful command, hoping it is approved unread | Optional allowed-commands lists: strict lists refuse other commands before they reach the approver, warning lists mark them. Exact match only |
| Clone a passkey | Signature counters must not go backwards (for authenticators that count) |

## Accepted limits

1. **A malicious requester.** A requester can ask for a value with a command that sends it elsewhere, and
   once it holds the plaintext it can use it however it likes: the label protects honest requesters and
   stops other programs from using the ciphertext. Deciding whether to trust a request is the
   approver's job. Allowed-commands lists help with mistakes and fatigue; a requester that runs its own
   code is not bound by them.
2. **Exposure while the command runs.** Anything that can inspect that process (the same user, root) can
   read the value. `--stdin` keeps it out of the process environment.
3. **Masking is an accident guard.** A command can re-encode the value, write it to a file or send it over
   the network; values shorter than 4 bytes are not masked.
4. **A compromised answering device or server host.** Out of scope.
5. **Visibility and denial of service (server).** Anyone who can reach the approver door can see pending
   requests (names, questions, commands) and deny them; denial needs no signature.
6. **Storage integrity (server).** Whoever can write the vault document can delete data, rewrite the
   audit log or change allowed-commands lists. They still cannot decrypt anything.
7. **Losing every passkey.** There is no recovery key. Register at least two.
8. **Metadata.** Item names, sites, accounts and allowed-commands lists are stored in clear text.
9. **Memory hygiene.** offchat and the page clear buffers that held plaintext, but Go's runtime and the
   JavaScript engine may have made copies.
10. **askpass shows its parent's command line.** sudo and ssh do not tell an askpass helper what asks; the
    command shown is read from the parent process and may be incomplete.

## Platform assumptions

- The browser and passkey provider support the WebAuthn PRF extension (server vault). Confirmed for an
  iPhone with Apple Passwords and a Mac with the same passkey synced through iCloud.
- Same-device passkeys only: cross-device (QR code) flows are reported to give a different PRF output.
