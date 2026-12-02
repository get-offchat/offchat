# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). While offchat is 0.x, a minor version may change the protocol.

## [Unreleased]

## [0.1.1] - 2026-12-02

### Fixed

- Through a tunnel, the page showed an error (502) after the answer was sent: offchat closed the tunnel
  before the confirmation reached the phone. The answer itself was delivered.
- A link through a new tunnel could fail to open for up to a minute while the tunnel's host name was
  not yet in DNS: offchat now shows the link once the tunnel address answers.
- When a tunnel provider failed at once, its last message could be missing from the error, and with it
  the retry on Cloudflare's "429 Too Many Requests".

## [0.1.0] - 2026-12-01

First release.

- `offchat ask`: a person types a value (a password, a card PIN, a code) for one command, answering in a
  browser on this computer, with `offchat answer` in another terminal, or on a phone through a tunnel
  (Cloudflare, Tailscale Serve and Funnel, or a tunnel of your own).
- `offchat askpass` and `offchat-askpass`: an askpass helper for `sudo -A` and `ssh`.
- `offchat server`: a self-hosted inbox with answers signed by a passkey, and a vault of secrets released
  for one command with a passkey approval (`offchat setup`, `list`, `run`); allowed-commands lists;
  file, PostgreSQL and MongoDB storage.
- The value is masked in the command's output when that output is not a terminal.
- Releases for macOS, Linux and Windows, a Homebrew tap, an install script and a container image.

offchat continues passkey-vault, whose server and vault it reimplements in Go with a new protocol (`offchat/v1`).

[Unreleased]: https://github.com/get-offchat/offchat/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/get-offchat/offchat/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/get-offchat/offchat/releases/tag/v0.1.0
