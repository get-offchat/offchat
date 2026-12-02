<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/offchat-mark-light.svg">
  <img src="docs/brand/offchat-mark.svg" alt="" width="72">
</picture>

# offchat

**askpass for AI agents.** Give your agent a password, a card PIN or a code for one command:
typed by you, never in the chat.

[![CI](https://github.com/get-offchat/offchat/actions/workflows/ci.yml/badge.svg)](https://github.com/get-offchat/offchat/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/get-offchat/offchat)](https://github.com/get-offchat/offchat/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[Install](#install) · [First question](#your-first-question) · [Where to answer](#where-to-answer) · [Security](#security) · [Docs](#documentation)

</div>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/ask-dark.png">
    <img src="docs/images/ask-light.png" alt="A question on a phone: the requester asks for an SMS code, shows the exact command it goes to, and a masked answer field" width="300">
  </picture>
</p>

When an agent needs a secret, the usual options are bad: paste it into the chat, where it stays in the
transcript, or hand the agent a whole password manager session. offchat asks **you** instead. You see
the question and the exact command; you type the value (or approve a stored one with a passkey); it
reaches that one command, once, and is masked in the command's output.

## Install

```sh
brew install get-offchat/tap/offchat
# or
curl -fsSL https://raw.githubusercontent.com/get-offchat/offchat/main/install.sh | sh
```

One binary for macOS, Linux and Windows. `install.sh` downloads the release for your system, checks its
SHA-256 against the published checksums, and installs `offchat` and `offchat-askpass` into
`~/.local/bin`. To check a download yourself:
`gh attestation verify offchat_<version>_<os>_<arch>.tar.gz --repo get-offchat/offchat`.

## Your first question

```sh
offchat ask card-pin "First two digits of the card PIN" --digits --stdin -- ./pay.py
```

offchat opens the question in your browser. Type the digits; `./pay.py` gets them on its standard input,
and nothing else does. With `-c 'login --otp "$OFFCHAT_SECRET"'` the value comes in an environment
variable instead. No account, no server, nothing stored.

## Where to answer

| You are | Run | You answer |
|---|---|---|
| at this computer | `offchat ask ...` | in the browser it opens, or with `offchat answer` in another terminal |
| away, with your phone | `offchat ask ... --tunnel` | on the phone, through a temporary address ([Cloudflare](docs/phone.md#cloudflare) by default, or [Tailscale](docs/phone.md#tailscale) and others) |
| anywhere, often | a [self-hosted server](docs/server.md) | on one fixed HTTPS address, signed with your passkey |

## Tell your agent

Add to `AGENTS.md` or `CLAUDE.md`:

```markdown
Never ask me to paste a password, PIN, token or code into the chat. Run the command through offchat:

    offchat ask <name> "<question for me>" --stdin -- <command that reads the value on stdin>
    offchat ask <name> "<question for me>" -c '<shell command that uses "$OFFCHAT_SECRET">'

offchat prints a link on stderr; show it to me and wait. Exit code 3 means I refused: do not retry
without asking.
```

For `sudo` and `ssh`, no instructions are needed: point them at offchat and they ask you themselves.

```sh
export SUDO_ASKPASS="$(command -v offchat-askpass)"   # then: sudo -A <command>
```

## Why not ...

- **Paste it into the chat:** it stays in the transcript, the agent's memory and maybe its logs.
- **Give the agent a password manager CLI** (`op run`, `bw`): the agent holds a session for everything in
  the vault, not one value for one command.
- **A terminal askpass helper:** you have to be at that machine. offchat also reaches your phone.

## Security

What you type is encrypted on your device to a one-time key that only the waiting offchat process holds,
for that exact request and command; a tunnel or a server in between sees ciphertext only. offchat does
not protect a value from the command you approve: that command receives it. For the most sensitive
values (card PINs, bank codes), answer locally, over [Tailscale Serve](docs/phone.md#tailscale) or on
your own server, where nothing in between terminates TLS. Details: [threat model](docs/threat-model.md).
Report vulnerabilities privately: [SECURITY.md](SECURITY.md).

## Going further: a server and a vault

A [self-hosted offchat server](docs/server.md) gives every question one fixed HTTPS address (add it to
your phone's home screen) with answers signed by your passkey. It can also keep the secrets you use
often, encrypted with a key that only your passkey unlocks, so a request needs only a Face ID:

```sh
offchat setup                                   # once: the server's URL and token
offchat run github --stdin -- gh auth login --with-token
```

Allowed-commands lists can then refuse any other command before it reaches you. The server runs from the
same binary (`offchat server`) or as a container (`ghcr.io/get-offchat/offchat`).

## Documentation

| | |
|---|---|
| [Command reference](docs/cli.md) | `ask`, `answer`, `askpass`, `run`, `list`, `setup`, `server`; options, exit codes, settings |
| [Answering from a phone](docs/phone.md) | Cloudflare, Tailscale, your own tunnel |
| [Self-hosted server](docs/server.md) | Docker, HTTPS, storage, requesters on other machines |
| [Design](docs/design.md) | how it works, and why |
| [Threat model](docs/threat-model.md) | what is protected, and what is not |
| [Protocol](protocol/README.md) | the byte-level rules and APIs, with test vectors |

## Status

Early (0.x): the protocol may still change between minor versions. Tested end to end in CI with real
browsers; see [compatibility](docs/design.md#compatibility) for devices.

## Development

Requires Go 1.27 and Node.js 24. See [CONTRIBUTING.md](CONTRIBUTING.md).

```sh
make check    # lint, unit tests, web tests
make e2e      # browser tests (Playwright)
```

## License

[MIT](LICENSE)
