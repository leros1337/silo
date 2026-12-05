# silo-relay

Cloudflare Worker for Silo. Untrusted by design: it never sees plaintext.
Push tokens are never stored. The only data it holds is the stash below: E2E-encrypted envelopes, for at most 120 s. See `../proto/PROTOCOL.md` section 6.2 for the API contract.

- `POST /v1/push` (desktop-signed): sends an APNs alert push carrying the envelope.
- `GET /v1/relay/{desktopId}/ws` (desktop-signed): desktop holds a WebSocket in a Durable Object (Hibernation API).
- `POST /v1/relay/{desktopId}` (unauthenticated, rate limited): forwards an envelope to that socket.
- `PUT /v1/relay/{desktopId}/stash/{id}` (desktop-signed): stores one envelope (<= 64 KiB, `envelope.id == id`, `envelope.from == desktopId`) in the desktop's Durable Object.
- `GET /v1/relay/{desktopId}/stash/{id}` (unauthenticated, rate limited): returns the envelope or 404. Not deleted on read.
- `POST /v1/push` also accepts `fetch` (instead of `envelope`) for requests too large for APNs (PROTOCOL 6.3); the payload carries `silo_fetch`.
- `GET /v1/health`

## Data held by the Worker

The stash briefly holds E2E-encrypted envelopes (ciphertext only) in Durable
Object storage: TTL 120 s, at most 16 per desktop (oldest evicted). Expiry is
enforced on read (an expired entry is never served) and an alarm deletes it.
Nothing else is persisted.

## Setup

```bash
bun install
cp .dev.vars.example .dev.vars   # fill in real values; .dev.vars is git-ignored
bunx wrangler dev
```

## Secrets

```bash
bunx wrangler secret put DESKTOPS      # {"<deviceId>":"<b64u x963 sig pub>"}
bunx wrangler secret put APNS_KEY_P8   # PEM PKCS#8 contents of the .p8 file
bunx wrangler secret put APNS_KEY_ID
bunx wrangler secret put APNS_TEAM_ID
bunx wrangler secret put APNS_TOPIC    # app bundle id
```

## Test / typecheck / deploy

```bash
bunx vitest run
bunx tsc --noEmit
bunx wrangler deploy
```

The per-IP limiter is the `RELAY_LIMITER` Workers Rate Limiting binding
(30 requests / 60 s, see `wrangler.jsonc`); the code skips it if unbound.
