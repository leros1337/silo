# relayd: self-hosted Silo relay

`relayd` is a single static Go binary that implements the Silo relay API
([PROTOCOL.md §6.2–§6.7](../proto/PROTOCOL.md#62-relay-api)). It is the
self-hosted alternative to the public relay at `https://silo-relay.neechan.pro`
(a Cloudflare Worker, [`relay/`](../relay)). Both implementations pass the
same conformance suite ([`proto/go/relaytest`](../proto/go/relaytest)).

A relay does three things:

- **Wakes the phone** through Apple Push Notifications when a desktop needs a
  signature (`POST /v1/push`), but only for desktops the phone has granted that
  right (signed push grants, revocable).
- **Carries replies back** from the phone to the desktop over a WebSocket the
  desktop keeps open (`/v1/relay/{desktop}/ws`, `POST /v1/relay/{desktop}`).
- **Stashes large requests** for 120 s that don't fit in a push (§6.3).

Everything it relays is end-to-end encrypted between desktop and phone. See
[Privacy](#privacy) below.

## Push modes

APNs only delivers notifications to an app from a server that holds an APNs
key for that app's bundle id. So which mode you pick depends on which iPhone
app you use:

| `push` | Use it when | Needs |
|---|---|---|
| `upstream` | You use the **official Silo app** from the App Store, but want your own relay. | Nothing secret. |
| `direct` | You build **your own copy of the app** (own bundle id) and have an Apple developer account. | An APNs auth key (`.p8`), key id, team id, your bundle id(s). |
| `none` | You don't want notifications. | Nothing. Requests reach the phone only while the app is open. |

- **upstream**: WebSockets, the stash and rate limiting run on your relay.
  Push requests and phone registrations (`POST /v1/push`,
  `POST|DELETE /v1/phones`, `POST /v1/phones/{revoke,claim,claim/confirm}`)
  are forwarded verbatim to the upstream (default `https://silo-relay.neechan.pro`),
  which checks the signatures and grants and talks to Apple. Your relay holds
  no secrets. Desktops on an upstream-mode relay send only "fetch" pushes,
  which carry no ciphertext, so the upstream never sees even encrypted
  requests: the phone fetches them from your desktop or from your relay's
  stash.
- **direct**: relayd talks to Apple itself (HTTP/2, ES256 provider token
  refreshed every 50 minutes). Create the key in the Apple Developer portal
  under *Keys → Apple Push Notifications service* and list your app's bundle
  id in `apns.topics`.

## Public or private

- `mode = "public"` (default): any desktop and phone may use the relay. Abuse
  is bounded by push grants (a desktop can only wake phones that paired with
  it) and by rate limits.
- `mode = "private"`: the desktop endpoints (push, WebSocket, stash) only
  accept desktop ids listed in `allowed_desktops`; anyone else gets `401`.
  Phones may always register (they only receive pushes from allowlisted
  desktops anyway). Get a desktop's id with `silo-agent info`.

## Running it

### Docker compose

```sh
cd relayd/deploy
cp ../relayd.example.toml relayd.toml   # edit: push mode, mode, allowlist
docker compose up -d --build
docker compose logs relayd               # shows the effective config
```

The compose file has a commented Caddy service that terminates TLS with
Let's Encrypt and proxies WebSockets. The image is distroless and non-root
(uid 65532), and keeps its state in the `/data` volume. To build the image
yourself, from the repository root: `docker build -f relayd/Dockerfile -t silo-relayd .`

### systemd

```sh
cd relayd && CGO_ENABLED=0 go build -trimpath -o relayd ./cmd/relayd
sudo install -m 0755 relayd /usr/local/bin/relayd
sudo install -D -m 0644 relayd.example.toml /etc/relayd/relayd.toml   # edit
sudo install -m 0644 deploy/relayd.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now relayd
```

The unit runs relayd as a `DynamicUser` with `ProtectSystem=strict`, state
in `/var/lib/relayd` (`StateDirectory`), and passes the APNs key in with
`LoadCredential` so it can stay root-only.

### TLS

- `tls.mode = "off"` (default): plain HTTP behind a reverse proxy (Caddy,
  nginx, a tunnel). Set `trusted_proxies` to the proxy's address so per-IP
  limits see the real client IP from `X-Forwarded-For`.
- `tls.mode = "files"`: your own certificate and key.
- `tls.mode = "autocert"`: Let's Encrypt via ACME. `listen = ":443"`,
  `tls.domains = ["relay.example.com"]`, optionally `tls.http_listen = ":80"`.

### Configuration

All settings are in [`relayd.example.toml`](relayd.example.toml), with
comments. Precedence: built-in defaults, then the TOML file (`-config`, or
`RELAYD_CONFIG`), then environment variables, then flags (`-listen`).
Secrets are best passed by environment or file:

| Variable | Setting |
|---|---|
| `RELAYD_APNS_KEY` / `RELAYD_APNS_KEY_FILE` | `.p8` PEM contents (`\n` escapes allowed) / path |
| `RELAYD_APNS_KEY_ID`, `RELAYD_APNS_TEAM_ID`, `RELAYD_APNS_TOPICS` | APNs key id, team id, comma-separated topics |
| `RELAYD_LISTEN`, `RELAYD_PUBLIC_URL`, `RELAYD_LOG_LEVEL` | listen address, public URL, log level |
| `RELAYD_MODE`, `RELAYD_ALLOWED_DESKTOPS` | `public`/`private`, comma-separated ids |
| `RELAYD_PUSH`, `RELAYD_UPSTREAM_URL` | push mode, upstream URL |
| `RELAYD_STORAGE_PATH`, `RELAYD_TRUSTED_PROXIES`, `RELAYD_TLS_MODE`, `RELAYD_TLS_DOMAINS` | |
| `RELAYD_LIMIT_<NAME>` | `<count>/<seconds>[/<burst>]` or `off`; names `PUSH_DESKTOP`, `PUSH_PHONE`, `REGISTER_IP`, `CLAIM_PHONE`, `WS_DESKTOP`, `STASH_DESKTOP`, `UNAUTH_IP`, `STATUS_DEVICE` (the Worker's `LIMIT_*` format) |

relayd prints the effective configuration, with secrets redacted, at every
start. `relayd -check -config FILE` validates a configuration and prints it
without starting.

Default limits follow §6.6: pushes 120/h per desktop (burst 30) and 240/h per
phone (counted only for pushes with a valid grant); registrations 20/h per
IP; token claims 3/h per phone; WebSocket connects 30/h per desktop; stash
writes 120/h per desktop; unauthenticated requests 60/min per IP. Over a
limit the answer is `429` with `Retry-After`. Health and info are never
limited. If many desktops reach your relay through one NAT, raise the per-IP
limits.

## Configuring clients

- **Desktop**: new setup: `silo-agent init --relay https://relay.example.com`,
  then pair (the relay URL travels in the pairing QR code). Already paired:
  `silo-agent relay set https://relay.example.com` moves the desktop and its
  phones without re-pairing (`relay set off` for direct Tailscale only).
- **Phone**: nothing to configure. It registers with the relay from each
  desktop's pairing data, and shows that relay (read-only, with its
  `/v1/info`) on the desktop's detail screen. The relay is the desktop's
  choice, because the desktop is the one that pushes through it. After a
  `relay set`, the phone registers at the new relay the next time Silo runs
  and unregisters from relays no desktop uses (Settings › Relays).
- If you run `direct` with your own app build, the phone warns when the
  relay's `apns_topics` don't include its bundle id (it then can't be woken).

## Privacy

What relayd stores (PROTOCOL.md §6.7):

- **Persistently** (`<storage.path>/relayd.db`, a bbolt file): per registered
  phone, its id, signing public key, APNs token, APNs environment, topic,
  grant revocations and timestamps. A registration is deleted on
  `DELETE /v1/phones`, when Apple reports the token gone (`410`), or after 180
  days without a refresh. Revocations outlive a `410` deletion (so the same
  phone re-registering doesn't revive revoked grants) and are swept 180 days
  after the last refresh.
- **Transiently, in memory**: stashed envelopes (at most 120 s, end-to-end
  encrypted), open WebSockets, rate-limit counters, pending token claims
  (120 s).
- **Never**: plaintext, SSH keys, or anything that identifies the servers you
  sign in to. The relay can't decrypt envelopes.
- **Logs**: at `info`, only lifecycle events (start, desktop
  connected/disconnected, APNs errors) with device ids and status codes. At
  `debug`, also one line per request with the route pattern, status and device
  id. Never bodies, signatures, APNs tokens or the APNs key.

With `push = "upstream"`, the upstream relay sees your phones' registrations
(token, topic) and the desktop/phone ids of each push, but not their content.

## Storage choice

Registrations live in [bbolt](https://github.com/etcd-io/bbolt): pure Go
(no cgo, so `CGO_ENABLED=0` static builds and distroless images work on
every platform), a single ACID file with crash-safe transactions, and a small
dependency for a two-table workload. SQLite (`modernc.org/sqlite`) would also
be cgo-free, but it is a much larger dependency and build for no gain here.

## Development

```sh
cd relayd
go test -race ./...     # unit tests + the conformance suite in-process
```

`internal/server/conformance_test.go` runs [`relaytest`](../proto/go/relaytest)
against relayd in public+direct, private+direct, upstream (relayd forwarding to
a second relayd in direct mode) and none modes, with a mock APNs over TLS/HTTP/2
and a fake clock.

To run the suite against any running relay, configure it with the suite's
fixtures and point the test at it. For relayd (from `proto/go`):

```sh
go run ./relaytest/cmd/relaytest-env -format relayd -apns-addr 127.0.0.1:8444 > /tmp/relayd-conf.env
set -a; . /tmp/relayd-conf.env; set +a
RELAYD_LISTEN=127.0.0.1:8787 RELAYD_STORAGE_PATH=:memory: relayd &
SILO_CONFORMANCE_URL=http://127.0.0.1:8787 SILO_CONFORMANCE_APNS_ADDR=127.0.0.1:8444 \
  go test ./relaytest -run External -v
```

For the Worker: write `relay/.dev.vars` with
`go run ./relaytest/cmd/relaytest-env -format worker -apns-addr 127.0.0.1:8444`
(it sets `APNS_HOST=http://127.0.0.1:8444`, the fixture APNs signing key, the topic
`pro.neechan.silo`, `LIMIT_UNAUTH_IP=off`,
`LIMIT_REGISTER_IP=off`), start
`bunx wrangler dev --local --ip 127.0.0.1 --port 8787 --persist-to .wrangler/conformance`
in `relay/`, then run the same `go test` line. Add `-private` to
`relaytest-env` and `SILO_CONFORMANCE_MODE=private` for a private relay, and
`SILO_CONFORMANCE_LIMITS="push_per_desktop=30,claims_per_phone=3"` to probe
limits.
