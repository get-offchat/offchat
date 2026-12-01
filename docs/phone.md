# Answering from a phone

`offchat ask --tunnel` makes the answer page reachable from your phone for as long as the question is
open, then closes it again. No server to run, nothing to install on the phone.

```sh
offchat ask otp "SMS code from the bank" --digits --tunnel --stdin -- ./login.sh
```

offchat prints a link; open it on the phone, type the value, send. The link carries an access token in
its `#` part: whoever has the link can answer, nobody else can. Send it to yourself through a channel you
trust (the agent that runs offchat shows it to you).

Which tunnel to use:

| Provider | Setup | Who can reach the page | Who terminates TLS |
|---|---|---|---|
| [Cloudflare](#cloudflare) (default) | `cloudflared` installed, no account | anyone with the link | Cloudflare |
| [Tailscale Serve](#tailscale) | Tailscale on the computer and the phone | your tailnet only | your computer |
| [Tailscale Funnel](#tailscale) | Tailscale on the computer | anyone with the link | your computer |
| [Your own](#your-own-tunnel) | any tool that forwards a local port | depends | depends |

The value itself is always encrypted in the phone's browser to the waiting offchat process, so a tunnel
sees ciphertext. What a provider that terminates TLS could do is change the page it forwards; for card
PINs and bank codes prefer Tailscale Serve, or a [self-hosted server](server.md).

## Cloudflare

```sh
brew install cloudflared     # or https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/
offchat ask ... --tunnel
```

offchat starts a Cloudflare quick tunnel (a random `*.trycloudflare.com` address, no account) and stops
it when the question ends. Cloudflare offers these tunnels for trying things out, without an uptime
guarantee, and often answers "429 Too Many Requests" for a minute; offchat waits and tries again.

## Tailscale

With Tailscale on the computer and the phone (and MagicDNS and HTTPS certificates enabled for the
tailnet), only your own devices can open the page, and TLS ends on your computer:

```sh
offchat ask ... --tunnel=tailscale            # tailnet only (tailscale serve)
offchat ask ... --tunnel=tailscale-funnel     # public (tailscale funnel)
```

offchat mounts the page under a path unique to the question
(`https://<machine>.<tailnet>.ts.net/offchat/<id>/...`) and removes the mapping afterwards. To make it
the default for `--tunnel`, put `tunnel = "tailscale"` in the [settings file](cli.md#settings).

## Your own tunnel

Any tool that forwards a local port works. For one run:

```sh
offchat ask ... --tunnel-cmd 'ngrok http {port} --log stdout' --tunnel-url 'regex:https://\S+\.ngrok-free\.app'
```

Or once, in the [settings file](cli.md#settings), then `--tunnel=ngrok`:

```toml
[tunnels.ngrok]
start = "ngrok http {port} --log stdout"
url   = 'regex:https://[a-z0-9-]+\.ngrok-free\.app'
stop  = ""              # optional: a command that removes the tunnel
mounted = false         # true if start serves the page under {path} on a shared host name
```

`{port}` is the local port of the answer page and `{path}` a path unique to the question; both are
substituted shell-quoted. `url` says where the public address comes from: `regex:` (the first match in the
output of `start`, which keeps running), `cmd:` (the output of a command run after `start` returned) or
`fixed:` (always the same address).

## Every day: a fixed address

A tunnel per question is enough now and then. If you answer often, a [self-hosted server](server.md)
gives one fixed HTTPS address that you can add to the phone's home screen, with answers signed by your
passkey and a vault for the secrets you use often.
