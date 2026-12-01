# Self-hosted server

`offchat server` gives your questions one fixed HTTPS address and adds a vault: secrets you use often,
stored encrypted with a key that only your passkey unlocks, released for one command with a Face ID.
Answers to questions are signed with your passkey too.

It listens on two doors:

| Door | Port | Serves | Reachable by |
|---|---|---|---|
| approver | 8740 | the approval page and its API | you, through an HTTPS reverse proxy |
| requester | 8741 | the [requester API](../protocol/README.md#41-requester-api-requester-door-port-8741) | offchat clients (`offchat setup`) |

## Checklist

- [ ] The server runs where the agents using it cannot change it (see [the requirement](threat-model.md#deployment-requirement)): a
  separate machine is simplest.
- [ ] An HTTPS reverse proxy serves one host name (for example `vault.example.com`) and forwards it to
  port 8740. Nothing else is served on that host name.
- [ ] Port 8741 is reachable only by offchat clients: loopback, or a private network.
- [ ] Storage is backed up (backups contain ciphertext only).
- [ ] At least two passkeys are registered: there is no other way back in.

## Run it

With Docker Compose (from a clone of this repository):

```sh
echo "OFFCHAT_ORIGIN=https://vault.example.com" > .env
OFFCHAT_IMAGE=ghcr.io/get-offchat/offchat:0.1 docker compose up -d --no-build
docker compose exec offchat offchat server show          # the setup code and the requester token
```

With the binary (Linux, macOS, Windows):

```sh
offchat server --origin https://vault.example.com --data-dir /var/lib/offchat
offchat server show --data-dir /var/lib/offchat           # the setup code and the requester token
```

To try it on one computer: `offchat server --dev` (origin `http://localhost:8740`, data in `./data`,
setup code and token printed).

The image runs as an unprivileged user on a read-only file system and writes only to `/data`.

| Option | Environment | Default |
|---|---|---|
| `--origin` | `OFFCHAT_ORIGIN` | required (the image sets `http://localhost:8740`) |
| `--data-dir` | `OFFCHAT_DATA_DIR` | required (the image uses `/data`) |
| `--storage` | `OFFCHAT_STORAGE` | file storage in the data directory |
| `--requester-hosts` | `OFFCHAT_REQUESTER_HOSTS` | loopback only |
| | `OFFCHAT_REQUESTER_TOKEN` | generated into the data directory |
| `--no-requester-token` | `OFFCHAT_REQUESTER_AUTH=off` | token required |
| `--bind` | `OFFCHAT_BIND` | `127.0.0.1` (`0.0.0.0` in the image) |
| `--approver-port`, `--requester-port` | | 8740, 8741 |

Prefer `OFFCHAT_STORAGE` over `--storage`: a database URL with a password stays out of the process list.

## HTTPS

WebAuthn needs HTTPS, and passkeys are bound to the host name (the RP ID). Choose it once: if the server
later starts with another origin, it refuses to start, because your passkeys would not work there.

| Where the server runs | How it gets an HTTPS address |
|---|---|
| a VPS or any server | point a DNS name at it and put a reverse proxy in front of 8740. With Caddy, which gets the certificate itself: `caddy reverse-proxy --from vault.example.com --to 127.0.0.1:8740` |
| a PaaS that runs containers | deploy `ghcr.io/get-offchat/offchat`, route the public address to 8740, mount a volume at `/data`, set `OFFCHAT_ORIGIN` (and optionally `OFFCHAT_REQUESTER_TOKEN`) in its settings |
| a machine at home | a tunnel that needs no open port (a named Cloudflare tunnel, Tailscale Serve or Funnel) to `http://127.0.0.1:8740` |

Whoever controls the proxy, the hosting account or the DNS name can change the page your phone loads.
Keep those out of your agents' reach.

## First-time setup

1. Read the setup code: `offchat server show` (in the container: `docker compose exec offchat offchat server show`).
2. Open the origin in the browser you will approve with (on the phone: the HTTPS address). Enter the
   code and create the first passkey. On an iPhone, Face ID may ask twice.
3. Add a second passkey (a security key, say) and keep it somewhere safe.
4. Add secrets: they are encrypted in the browser before they are uploaded.

A question sent before setup offers this setup inside its own link.

## Connect offchat to it

On the machine where agents run:

```sh
OFFCHAT_TOKEN=<requester-token> offchat setup --server http://127.0.0.1:8741
```

`offchat ask` then asks through the server by default (`--local` overrides), and `offchat run` and
`offchat list` use it.

### Requesters on another machine

The requester door is loopback-only by default. Never expose it to the internet over plain HTTP.

- **Over a private network** (home LAN, WireGuard, Tailscale, a cloud provider's private network):
  publish 8741 on the private address (`OFFCHAT_REQUESTER_PUBLISH=<private-ip>` with Compose), accept the
  name clients use (`OFFCHAT_REQUESTER_HOSTS=<private-ip>`), then `offchat setup --server
  http://<private-ip>:8741`. Ports published by Docker bypass host firewalls such as ufw.
- **Over HTTPS on a separate host name** (no private network, for example a PaaS): put a second host name,
  outside the approval host name, in front of 8741 (`offchat.example.com`), accept it
  (`OFFCHAT_REQUESTER_HOSTS=offchat.example.com`), then `offchat setup --server https://offchat.example.com`.

## Requester token

Clients send a token with every call. The server generates it on first start into
`<data-dir>/requester-token` (mode 0600); on a platform with a secret store, set `OFFCHAT_REQUESTER_TOKEN`
(32+ characters) instead. The token keeps strangers from filling your screen with requests; it does not
protect secrets (approval does).

## Storage

| `OFFCHAT_STORAGE` | Stores |
|---|---|
| empty or `file` | `vault.json` and `audit.log` in the data directory |
| `postgresql://user:password@host/db` | tables `offchat_vault` and `offchat_audit` (created if missing) |
| `mongodb://host/db` | collections `vault_state` and `audit` (database `offchat` if the URL names none) |

With Compose: `docker compose --profile postgres up -d` (set `POSTGRES_PASSWORD` and
`OFFCHAT_STORAGE=postgresql://offchat:<password>@postgres/offchat`), or `--profile mongodb`
(`OFFCHAT_STORAGE=mongodb://mongodb/offchat`). Run one server per vault: pending requests live in its
memory.

## Allowed-commands lists

A list limits a secret or a question to the commands on it. Strict lists refuse other commands before
they reach you (`offchat` exits with 3); warning lists show them with a warning. Add a command with
"Also allow this command" while approving it (one passkey prompt), or on the management page. Matching is
exact. A list does not bind what a program does: point it at programs the agent cannot edit.

## Updating

Deploy a specific, reviewed version (an image digest or a release tag), not "latest": the approval page
is security-critical code.

## Same machine as the agents

If the server must run on the computer where agents run under your account, it has to be out of their
reach: a separate OS user started by the system service manager, binary and data not writable by your
account, and no control of the service manager, the reverse proxy or the container runtime from it.
Otherwise an agent could change the page and capture what it unlocks.
