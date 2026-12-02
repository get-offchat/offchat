# offchat: notes for working on this repository

offchat is "askpass for AI agents": a person types a password, card PIN or code (or approves a stored
secret with a passkey), and it reaches exactly one command, never the agent's chat or logs.
One Go binary is both the CLI (`offchat ask|askpass|answer|run|list|setup`) and the self-hosted server
(`offchat server`). Read `docs/design.md` before changing behaviour.

## Layout

| Path | Contents |
|---|---|
| `cmd/offchat/` | `main` only: wires the CLI together |
| `internal/protocol/` | byte-level rules (labels, challenges, validation); checked against `protocol/vectors/` |
| `internal/cli/` | commands and flags |
| `internal/ask/` | the in-process answer server for Local and Tunnel modes |
| `internal/tunnel/` | tunnel providers (cloudflare, tailscale, user-defined) |
| `internal/run/` | running the command: env/stdin delivery, signals, output masking |
| `internal/client/` | client for a self-hosted server's requester API |
| `internal/server/`, `internal/store/` | the self-hosted server (inbox + vault) and its storage |
| `internal/httpapi/` | HTTP plumbing shared by every endpoint and client: security headers, JSON bodies, the error format |
| `internal/fsutil/` | atomic 0600 writes for config, vault, tokens and pending files |
| `internal/config/` | the settings file; `Effective()` applies `OFFCHAT_*` overrides once |
| `web/` | the one approval page, embedded into the binary (`web/web.go`) |
| `protocol/` | public protocol spec and test vectors (`vectors/`) |
| `docs/` | design, threat model, guides |

Packages under `internal/` are not a public API. Keep `cmd/offchat` thin.

## Commands

```sh
make check        # golangci-lint (with gofmt/goimports) + go test -race + web tests
make build        # bin/offchat
make vectors      # regenerate protocol/vectors after a change to the byte-level rules
make e2e          # browser end-to-end tests with Playwright (first time: cd e2e && npx playwright install chromium)
```

Run `make check` before every commit. CI runs the same targets.

## Rules

- Everything in the repository is English: code, comments, docs, commit messages, UI text.
- Go: follow Effective Go and the Go Code Review Comments; wrap errors with `%w`; pass `context.Context`
  first; no global state outside `main`; no `panic` for expected errors. Prefer the standard library;
  add a dependency only with a reason (note it in the commit message).
- Every `//nolint` names the linter and says why.
- The protocol is a public contract. A change to labels, challenges, field rules or API shapes updates,
  in the same change: `internal/protocol`, `web/js/formats.js`, `protocol/` docs, the vectors
  (`make vectors`), and `docs/openapi/`.
- The web page loads nothing external (CSP `default-src 'none'`), uses no inline script or style, renders
  untrusted text with `textContent`, and uses relative URLs only (it may be served under a path prefix).
- Secrets never go to logs, errors, the audit log or disk. Zero buffers that held plaintext when done.
- A change that affects what is protected updates `docs/threat-model.md`.
- Tests: table-driven where it fits; `go test -race`; no network access except loopback in unit tests.
