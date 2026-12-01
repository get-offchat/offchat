# Contributing

Issues and pull requests are welcome. Read [docs/design.md](docs/design.md) first; for anything that
touches security, also [docs/threat-model.md](docs/threat-model.md).

## Setup

Go 1.27, Node.js 24, [golangci-lint](https://golangci-lint.run) 2.x.

```sh
make check        # golangci-lint (with gofmt and goimports), go test -race, page tests
make build        # bin/offchat
make e2e          # browser tests; first time: cd e2e && npx playwright install chromium
```

## Rules

- Keep the page (`web/`) free of build steps and dependencies: reviewers must be able to read every line
  that runs next to a passkey or a typed value.
- The protocol is a public contract. A change to labels, challenges, field rules or API shapes updates, in
  the same change: `internal/protocol`, `web/js/formats.js`, `protocol/README.md`, the vectors
  (`make vectors`) and `protocol/openapi/`.
- Add a dependency only with a reason, and say it in the commit message.
- Security issues go through [SECURITY.md](SECURITY.md), not public issues.
- Add a line under `## [Unreleased]` in `CHANGELOG.md` for user-visible changes.

## Optional tests

| Tests | Enable with |
|---|---|
| PostgreSQL and MongoDB storage (`internal/store`) | `OFFCHAT_TEST_POSTGRES_URL=postgresql://...` and/or `OFFCHAT_TEST_MONGODB_URL=mongodb://...` (scratch databases: the tests drop what they create) |

CI runs them, the browser tests and a container smoke test on every push.

Releases are cut by maintainers; see [RELEASING.md](RELEASING.md).
