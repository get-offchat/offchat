# Command reference

`offchat --help` and `offchat <command> --help` show the same options.

## `offchat ask`

```
offchat ask [options] NAME PROMPT -- COMMAND [ARG...]
offchat ask [options] NAME PROMPT -c 'SHELL COMMAND'
```

Asks a person to type a value and runs `COMMAND` once with it. Nothing is stored.

- `NAME` (`^[A-Za-z0-9._-]{1,64}$`) names the question: it appears in logs and allowed-commands lists.
- `PROMPT` is the question, shown quoted as the requester's (1–200 characters, one line).
- The command after `--` runs directly, without a shell; the person sees it shell-quoted. With `-c` it
  runs through `/bin/sh -c` (`cmd /c` on Windows) and the person sees the string exactly.

| Option | Default | Meaning |
|---|---|---|
| `--digits` | text | the answer is digits: a numeric keyboard, and iOS offers codes from Messages |
| `--stdin` | off | write the value to the command's standard input instead of `$OFFCHAT_SECRET` |
| `--env NAME` | `OFFCHAT_SECRET` | environment variable for the value |
| `--mask` / `--no-mask` | output that is not a terminal | mask the value in the command's output always / never |
| `--tunnel[=PROVIDER]` | off | answer from another device; see [phone.md](phone.md) |
| `--tunnel-cmd`, `--tunnel-url`, `--tunnel-stop` | | a tunnel of your own, for one run |
| `--server URL` | the saved server, if any | ask through a self-hosted server |
| `--local` | | answer on this computer even if a server is saved |
| `--timeout` | `5m` | how long the question stays open |
| `--no-open` | | do not open the browser |
| `--key-bits` | `3072` | size of the one-time RSA key (2048, 3072, 4096) |
| `--listen` | `127.0.0.1:0` | address of the local answer page |

Where the question goes: `--tunnel` or `--tunnel-cmd`; else `--server`, or the server `offchat setup`
saved (unless `--local`); else this computer.

## `offchat answer`

```
offchat answer [ID] [--deny]
```

Answers an open `offchat ask` question on this computer from a terminal: shows the question and the
command, then reads the value without echoing it. With several open questions it asks which one.

## `offchat askpass` and `offchat-askpass`

`sudo -A` and `ssh` run an askpass program with the prompt as its only argument and read the answer from
its standard output. `offchat-askpass` is offchat under that role (a link installed next to `offchat`):

```sh
export SUDO_ASKPASS="$(command -v offchat-askpass)"     # sudo -A ...
export SSH_ASKPASS="$(command -v offchat-askpass)" SSH_ASKPASS_REQUIRE=force
```

The person sees the prompt and the command that asks (read from the parent process). Where it is
answered comes from `askpass` in the settings file or `$OFFCHAT_ASKPASS`: `local` (default), `tunnel`,
`tunnel:<provider>` or `server`. Refusing makes the askpass exit non-zero, which sudo and ssh treat as a
failed password.

## `offchat run`, `offchat list`, `offchat setup` (with a server)

```
offchat setup [--server URL] [--token-stdin]         # once: save the server's requester URL and token
offchat list [--json]                                # the vault's secret names (never values)
offchat run [options] SECRET -- COMMAND [ARG...]     # use a stored secret for one run, after approval
```

`setup` checks the URL and the token against the server before saving them. The URL is the server's
**requester** address (port 8741 by default), not the approval page. Without a terminal, give the token
in `$OFFCHAT_TOKEN` or with `--token-stdin`.

`run` takes `-c`, `--stdin`, `--env`, `--mask`, `--no-mask`, `--key-bits` like `ask`, and `--timeout`
(default `330s`, how long to wait for a decision).

## `offchat server`

Runs the self-hosted server; see [server.md](server.md).

## Exit codes

| Code | Meaning |
|---|---|
| the command's own | the value was delivered and the command ran (128 + N if signal N killed it) |
| 2 | usage error |
| 3 | refused: the person denied it, or an allowed-commands list refused the command without asking |
| 4 | expired, or `--timeout` passed |
| 5 | server, network or protocol error |
| 127 | the command was not found |
| 130 | interrupted |

## How the value is handled

- A new RSA key pair is generated in memory for every question and dropped after one decryption.
- The value reaches only the one command: through its environment or its standard input. offchat never
  prints, logs or stores it.
- When the command's output goes to a pipe or a file (an agent, CI, a log), offchat replaces the value
  in it with `***`, as is and URL-encoded. This guards against accidents; it is not a boundary: the
  command can still re-encode the value or send it elsewhere. Values shorter than 4 bytes are not
  masked (offchat says so).
- With the value in an environment variable and nothing to mask, offchat replaces itself with the command
  (`exec`). Otherwise the command runs as a child: `SIGTERM`, `SIGHUP` and `SIGINT` (when not from a
  terminal's Ctrl-C) are passed on, and offchat exits with the command's status.

## Settings

`~/.config/offchat/config.toml` (`$XDG_CONFIG_HOME/offchat`, `%APPDATA%\offchat` on Windows, or
`$OFFCHAT_CONFIG`), mode 0600 because it may hold the server token. Flags win over environment variables,
which win over the file.

```toml
tunnel  = "tailscale"        # what a bare --tunnel uses (default cloudflare)  [$OFFCHAT_TUNNEL]
askpass = "tunnel"           # where offchat-askpass asks                       [$OFFCHAT_ASKPASS]
server  = "https://offchat.example.com"   # written by offchat setup             [$OFFCHAT_SERVER]
token   = "offr_..."                      # written by offchat setup             [$OFFCHAT_TOKEN]

[tunnels.ngrok]              # a tunnel of your own; see phone.md
start = "ngrok http {port} --log stdout"
url   = 'regex:https://[a-z0-9-]+\.ngrok-free\.app'
```

Open questions are listed for `offchat answer` in `$XDG_STATE_HOME/offchat/pending`
(`~/.local/state/offchat/pending`), readable by their owner only, and removed when answered.
