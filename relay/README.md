# silo-relay

Cloudflare Worker + Durable Objects implementation of the Silo relay
(`../proto/PROTOCOL.md` §6.2–§6.7). It runs the public instance at
`https://silo-relay.neechan.pro`; `../relayd` is the self-hostable Go twin, and both
must pass the conformance suite in `../proto/go/relaytest`.

The relay is untrusted by design: it never sees plaintext. Phones register
their own APNs token; desktops wake a phone only with a phone-signed grant.

## API

Device authentication (desktops and phones alike): `X-Silo-Device`,
`X-Silo-Key`, `X-Silo-Timestamp`, `X-Silo-Signature`. The relay checks
`deviceID(X-Silo-Key) == X-Silo-Device` (ids are self-certifying, no registry),
`|now - ts| <= 60 s` and the ECDSA signature. Every failure is
`401 {"error":"unauthorized"}`.

| Method & path | Auth | |
|---|---|---|
| `GET /v1/health` | – | `{"ok":true}` |
| `GET /v1/info` | – | `impl: "silo-relay-worker"`, version from `package.json`, mode, `push: direct\|none`, `apns_topics`, `stash_ttl: 120` |
| `POST /v1/phones` | phone | `{token, env, topic}`: register or refresh. `409` token held by another phone, `422` topic not pushable |
| `DELETE /v1/phones` | phone | Removes registration, token index entry and revocations: `200 {"deleted":true}`, `404` if not registered |
| `POST /v1/phones/revoke` | phone | `{desktop, before}`: reject that desktop's grants with `iat < before` (strict): `200 {"revoked":true}`, `404` if not registered |
| `POST /v1/phones/claim` | phone | Same body as registration. Token held by another phone: background push with a nonce to it, `202`. Token free / already ours: registered, `200` |
| `POST /v1/phones/claim/confirm` | phone | `{nonce}` within 120 s: the token moves to this phone (the old holder's registration and revocations are deleted), `200`; wrong, expired or foreign nonce `403` |
| `POST /v1/push` | desktop | `{phone, grant, envelope\|fetch}`. Checks the grant, sends APNs with the registered token/env/topic |
| `GET /v1/relay/{desktopId}/ws` | desktop (= id) | WebSocket for phone → desktop envelopes (newest connection wins, old one closed with 1012) |
| `POST /v1/relay/{desktopId}` | – | Forward one envelope (`to == desktopId`, ≤ 64 KiB): `202` / `503` not connected |
| `PUT /v1/relay/{desktopId}/stash/{id}` | desktop (= id) | Stash an envelope for the fetch path (§6.3) |
| `GET /v1/relay/{desktopId}/stash/{id}` | – | Fetch a stashed envelope or `404`; not deleted on read |

`POST /v1/push` checks, in order: body shape (`400`), `envelope.from` /
`fetch.from` = authenticated desktop (`403`), APNs payload ≤ 4096 bytes
(`413`), `grant.phone == phone` and `grant.desktop ==` authenticated desktop
(`403`), the phone is registered (`404`), the grant signature verifies with the
registered `sig_pub` (`403`) and it isn't revoked (`403`). APNs `410` or
`400 BadDeviceToken` → `410`, and the registration is deleted; other APNs
errors → `502` with `reason`. With `push: none` it answers `503`.

**Token claims** (§6.5): the claim push is `apns-push-type: background`,
`apns-priority: 5`, payload `{"aps":{"content-available":1},"silo_claim":{"nonce":"<b64u 16 bytes>"}}`,
sent with the claimer's `env`/`topic`. The nonce is single use and bound to
the claiming phone id. An APNs `410` on the claim push answers `410` and
unregisters the stale holder.

## Modes

- **Public** (default): any desktop or phone may use the relay; abuse is
  bounded by grants and rate limits.
- **Private**: set the `DESKTOPS` secret to a JSON array of desktop ids
  (the legacy `{"<id>":"<key>"}` object still works). Desktop endpoints
  (push, WebSocket, stash PUT) then require an allowlisted id (uniform `401`).
  Phones may always register. A malformed `DESKTOPS` fails closed.
- **Push**: `direct` when `APNS_KEY_P8`, `APNS_KEY_ID`, `APNS_TEAM_ID` and
  `APNS_TOPIC` are all set, else `none` (registration and claims answer `422`,
  push `503`).

## Durable Objects

| Binding | Class | One instance per | Holds |
|---|---|---|---|
| `RELAY` | `RelayHub` | desktop id | WebSocket, stash (≤ 16 envelopes, 120 s) |
| `PHONES` | `PhoneRegistry` | phone id | `reg` = `{id, sig_pub, token, env, topic, updated}`, `rev:<desktop>` = `before`, `rev_until` (revocations kept after a 410), `claim` (pending claim, 120 s); one alarm for retention and claim expiry |
| `TOKENS` | `TokenIndex` | hex SHA-256(token) | `owner` phone id (token uniqueness; the raw token is never a DO name), `claim:<claimer>` = `{nonce, exp}` |
| `LIMITS` | `Limiter` | `<limit>:<subject>` | token bucket; deleted by alarm once full again |

All use SQLite-backed storage (migration tags `v1`, `v2`).

## Limits (§6.6)

Over a limit: `429 {"error":"rate limited"}` with `Retry-After` (seconds).
Defaults, overridable with vars (`"<count>/<seconds>[/<burst>]"` or `"off"`):

| Var | Default | Scope |
|---|---|---|
| `LIMIT_PUSH_DESKTOP` | `120/3600/30` | push per desktop (checked right after auth) |
| `LIMIT_PUSH_PHONE` | `240/3600` | push per phone (only after the grant is valid) |
| `LIMIT_REGISTER_IP` | `20/3600` | phone endpoints (`/v1/phones*`) per client IP, after auth |
| `LIMIT_CLAIM_PHONE` | `3/3600` | claim pushes per phone id |
| `LIMIT_WS_DESKTOP` | `30/3600` | WebSocket connects per desktop |
| `LIMIT_STASH_DESKTOP` | `120/3600` | stash PUT per desktop |
| `LIMIT_UNAUTH_IP` | `60/60` | relay POST and stash GET per client IP |
| `LIMIT_STATUS_DEVICE` | `60/60` | `GET /v1/relay/{desktopId}/status` per authenticated device id |

The unauthenticated per-IP limit uses the `RELAY_LIMITER` Workers Rate
Limiting binding (60 / 60 s, `wrangler.jsonc`) unless `LIMIT_UNAUTH_IP` is
set, in which case the `Limiter` Durable Object enforces the configured value.

## Data held by the relay (§6.7)

- **Persistently**, per registered phone: its id, signing public key, APNs
  token, environment, topic, revocations and the last-refresh timestamp.
  A pending token claim (the claimer's token/env/topic and a nonce) lives at
  most 120 s.
  Deleted on `DELETE /v1/phones`, on an APNs `410` and after 180 days without
  a refresh. After an APNs `410` the phone's revocations are kept until that
  180-day point, so a phone that re-registers does not revive revoked grants.
- **Transiently**: stashed envelopes (E2E-encrypted, ≤ 120 s, ≤ 16 per
  desktop) and open WebSockets; rate-limit buckets (counters only, removed
  once refilled).
- **Never**: plaintext, SSH keys, or anything identifying the servers you sign
  in to. The Worker code logs no bodies, signatures or tokens. Note that
  `observability` is enabled in `wrangler.jsonc`; Workers invocation logs
  record request metadata (including the URL path, which contains desktop ids).

## Setup

```bash
bun install
cp .dev.vars.example .dev.vars   # fill in; .dev.vars is git-ignored
bunx wrangler dev
```

## Secrets

`APNS_TEAM_ID` and `APNS_TOPIC` are already set in production.

```bash
bunx wrangler secret put APNS_KEY_P8   # PEM PKCS#8 contents of the .p8 file
bunx wrangler secret put APNS_KEY_ID
bunx wrangler secret put APNS_TEAM_ID  # if not set yet
bunx wrangler secret put APNS_TOPIC    # app bundle id(s), comma-separated
bunx wrangler secret put DESKTOPS      # only for private mode: ["<desktopId>", ...]
```

The relay is public by default; to switch an existing private deployment to
public, delete the secret: `bunx wrangler secret delete DESKTOPS`.

## Test / typecheck / deploy

```bash
bunx vitest run
bunx tsc --noEmit
bunx wrangler deploy
```

## Conformance

Run the Worker locally under `wrangler dev` with APNs pointed at a local mock,
then run the Go suite against `http://127.0.0.1:8787`.

1. Start an APNs mock on `127.0.0.1:8444` (the suite's own, or any HTTP server
   answering `POST /3/device/{token}` with `200` + `apns-id`).
2. Create `relay/.dev.vars` (any throwaway P-256 key works for the mock):

   ```bash
   openssl ecparam -name prime256v1 -genkey -noout \
     | openssl pkcs8 -topk8 -nocrypt -out /tmp/silo-apns-test.p8
   # A single-line PEM is fine: header lines and whitespace are stripped.
   cat > .dev.vars <<EOF
   APNS_KEY_P8="$(tr -d '\n' < /tmp/silo-apns-test.p8)"
   APNS_KEY_ID=TESTKEY123
   APNS_TEAM_ID=TESTTEAM12
   APNS_TOPIC=pro.neechan.silo
   APNS_HOST=http://127.0.0.1:8444
   # All tests share 127.0.0.1: lift the per-IP limits unless testing them.
   LIMIT_UNAUTH_IP=off
   LIMIT_REGISTER_IP=off
   EOF
   ```

   Add `DESKTOPS=[...]` for private-mode runs, or any `LIMIT_*` value the
   suite expects.
3. Start the Worker with fresh local state:

   ```bash
   rm -rf .wrangler/conformance
   bunx wrangler dev --local --ip 127.0.0.1 --port 8787 --persist-to .wrangler/conformance
   ```

   Instead of `.dev.vars` you can keep the file elsewhere and pass
   `--env-file /path/to/conformance.env`.

`APNS_HOST` must be an `http(s)://` URL and is meant only for tests and
local runs. Production leaves it unset and uses `api.sandbox.push.apple.com`
or `api.push.apple.com` according to each phone's registered `env`.
