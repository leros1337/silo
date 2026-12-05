# Silo protocol v1

Silo turns an iPhone into an SSH agent backend. SSH private keys are generated
inside the iPhone Secure Enclave and never leave it. A desktop agent
(`silo-agent`, Go, macOS + Windows) speaks the OpenSSH agent protocol locally
and forwards every signature request to the phone, where the user approves it.

```
ssh / git ─► silo-agent ──(1) push via relay Worker──► APNs ─► iPhone
                 ▲                                               │
                 └──(2) response: Tailscale direct (preferred) ──┘
                     or relay Worker WebSocket (fallback)
```

The relay Worker is **untrusted**: every message between desktop and phone is
end-to-end encrypted and signed. The Worker stores nothing persistent; large
requests may sit in its memory, encrypted, for up to 120 s (§6.3).

This document is normative. Test vectors live in `proto/vectors/`. Every
implementation (Go agent, Swift app, TypeScript Worker) must pass them.

---

## 1. Primitives

| Purpose | Algorithm |
|---|---|
| Encryption | HPKE (RFC 9180) **Base mode**, `DHKEM(P-256, HKDF-SHA256)` / `HKDF-SHA256` / `AES-256-GCM` (ids 0x0010 / 0x0001 / 0x0002). CryptoKit: `HPKE.Ciphersuite.P256_SHA256_AES_GCM_256`. Go: `crypto/hpke`. |
| Sender authentication | ECDSA P-256 with SHA-256. Signature encoding: **raw `r‖s`, 64 bytes** (CryptoKit `rawRepresentation`, WebCrypto native). |
| Public key encoding | P-256 uncompressed X9.63 point, 65 bytes (`0x04‖X‖Y`). |
| Binary in JSON | base64url **without padding** (RFC 4648 §5), referred to as `b64u`. |
| SSH keys | `ecdsa-sha2-nistp256` (default) and `ssh-mldsa-87` (optional, post-quantum, phone on iOS 26+). Secure Enclave supports nothing else. See §8. |

## 2. Device identity

Every device (desktop or phone) owns two P-256 key pairs:

- **KEM key** (`kem`) – receives HPKE-encrypted messages.
- **Signing key** (`sig`) – signs every envelope it sends.

On the phone both should live in the Secure Enclave (no biometry required; they
are transport keys, not SSH keys). They must be readable by the Notification
Service Extension (shared keychain access group). On the desktop they live in
the per-user config dir (`identity.json`, mode 0600) for v1.

**Device ID** = `b64u(SHA-256(sig_pub_x963)[0:16])` → 22 characters.

## 3. Envelope

All messages travel in an envelope:

```json
{
  "v": 1,
  "kind": "sign_request",
  "from": "<device id>",
  "to": "<device id>",
  "id": "<b64u of 16 random bytes>",
  "ts": 1764800000,
  "enc": "<b64u HPKE encapsulated key, 65 bytes>",
  "ct": "<b64u HPKE ciphertext>",
  "sig": "<b64u raw ECDSA r||s, 64 bytes>"
}
```

`kind` ∈ `sign_request`, `sign_response`, `pair_confirm`, `phone_update`.

### 3.1 Header string (AAD)

```
header = "silo/v1\n" + kind + "\n" + from + "\n" + to + "\n" + id + "\n" + decimal(ts)
```

(UTF-8, `\n` = 0x0A, no trailing newline. `ts` is a base-10 integer with no
leading zeros / sign.)

### 3.2 Seal (sender)

1. `enc, ctx = HPKE.SetupBaseS(recipient.kem_pub, info = "silo/v1 envelope")`
2. `ct = ctx.Seal(aad = header, pt = UTF-8 JSON plaintext)` (first and only message, sequence 0)
3. `sig_input = "silo/v1/sig\n" + header + "\n" + b64u(enc) + "\n" + b64u(ct)`
4. `sig = ECDSA_P256_SHA256(sender.sig_priv, sig_input)` as raw `r‖s`.

### 3.3 Open (recipient)

1. `v == 1`, `to == own device id`, `kind` known.
2. Look up `from` among paired peers and verify `sig` over `sig_input` with the
   peer's `sig_pub`. **Verify before decrypting.**
3. `|now − ts| ≤ 120 s` (`pair_confirm`: ≤ 600 s).
4. Replay cache: reject a `(from, kind, id)` seen in the last 10 minutes.
   Record the entry once steps 2–3 succeed, before decrypting.
5. HPKE open with own `kem_priv`, `info = "silo/v1 envelope"`, `aad = header`.

**Exception: `pair_confirm`.** The sender's signing key is only known from
inside the ciphertext. The desktop decrypts first, **and only while an
unexpired pairing session exists** (otherwise `401` without decrypting). It then
requires `env.from == phone.id == deviceID(phone.sig)` and verifies `sig` with
`phone.sig` before checking the secret (§5).

### 3.4 General rules

- Optional fields are **omitted**, never sent as empty strings or empty objects.
  Receivers treat an empty value the same as an absent one.
- Envelope `id` for `pair_confirm` and `phone_update` is 16 random bytes (b64u).
- Before APNs registration the phone sends `apns` absent; the desktop then
  cannot push and fails sign requests for that phone with a clear error.
- Unpairing is local on each side in v1 (no protocol message).

## 4. Message payloads (plaintext JSON)

### 4.1 `sign_request` (desktop → phone)

```json
{
  "key": "<b64u SSH public key blob>",
  "data": "<b64u data to sign>",
  "flags": 0,
  "expires": 1764800060,
  "ctx": {
    "desktop": "mac-studio",
    "process": { "pid": 4242, "name": "git", "path": "/usr/bin/git",
                 "chain": ["ssh", "git", "zsh"] },
    "session_bind": { "host_key": "<b64u SSH host key blob>", "forwarded": false }
  },
  "reply": { "endpoints": ["http://100.101.102.103:7465"], "relay": true }
}
```

`ctx` is advisory (desktop-supplied). The phone MUST independently classify
`data` (§7) and show that as the primary description. `ctx.process` and
`ctx.session_bind` are optional.

The envelope `id` is the request id. The phone must ignore requests where
`now > expires`.

### 4.2 `sign_response` (phone → desktop)

Envelope `id` **equals** the request id.

```json
{ "status": "approved", "signature": "<b64u SSH signature blob>" }
{ "status": "denied" }
{ "status": "error", "error": "human readable" }
```

The desktop MUST verify `signature` against the requested key and data before
returning it to the SSH client.

### 4.3 `pair_confirm` (phone → desktop), §5

```json
{
  "secret": "<b64u 32 bytes from the QR code>",
  "phone": {
    "id": "<device id>", "name": "Lain's iPhone",
    "kem": "<b64u x963>", "sig": "<b64u x963>",
    "apns": "<hex APNs device token>", "apns_env": "development"
  },
  "keys": [ { "name": "GitHub", "blob": "<b64u SSH public key blob>", "policy": "biometry" } ]
}
```

### 4.4 `phone_update` (phone → desktop)

Same shape as `pair_confirm` without `secret`. Sent when keys or the APNs token
change. Replaces the stored phone record and key list.

Key `policy`: `biometry` (Face ID / Touch ID every use, optionally reused for a
user-set window while the app is alive) or `presence` (device unlocked + tap
"Approve" in the notification; no app launch needed).

## 5. Pairing

1. `silo-agent pair` generates `secret` (32 random bytes, single use, 5 min
   expiry) and shows a QR code containing
   `silo://pair?p=<b64u(JSON)>`:

   ```json
   { "v": 1, "id": "<desktop id>", "name": "mac-studio", "os": "darwin",
     "kem": "<b64u x963>", "sig": "<b64u x963>",
     "endpoints": ["http://100.101.102.103:7465", "http://mac-studio.tail1234.ts.net:7465"],
     "relay": "https://silo-relay.example.workers.dev",
     "secret": "<b64u 32 bytes>", "exp": 1764800300 }
   ```

2. The phone checks `id == deviceID(sig)`, stores the desktop, and sends a
   `pair_confirm` envelope to the first reachable endpoint (fallback: relay).
3. The desktop accepts a `pair_confirm` only if:
   `env.from == phone.id == deviceID(phone.sig)`, `sig` verifies with
   `phone.sig`, `secret` matches in constant time, is unexpired and unused.
4. The desktop then stores the phone and its keys. HTTP 200 = paired.

## 6. Transports

### 6.1 Desktop inbox (direct, over Tailscale)

`silo-agent` listens on its Tailscale address (100.64.0.0/10 or the
configured address), default port **7465**, plain HTTP (WireGuard + E2E).

- `POST /v1/inbox` – body: one envelope (≤ 64 KiB).
  `202` accepted · `200` paired (`pair_confirm`) · `400` malformed ·
  `401` bad signature/unknown peer · `404` no such pending request ·
  `409` replay · `410` expired.
- `GET /v1/health` → `200 {"ok":true,"id":"<desktop id>"}`.
- `GET /v1/outbox/{id}` → `200` with the sealed `sign_request` envelope for a
  request that is still pending, else `404`. Used by the fetch path (§6.3).
  Subject to the same rate limits as the inbox.

Rate limiting and overload use **`503` with `Retry-After`**, never `429`. A `4xx`
is final for the phone (§6.2), so a throttled phone must still be able to fall
back to the relay.

The listening addresses follow Tailscale: the desktop rebinds when its tailnet
addresses appear or change, and each `sign_request` carries the endpoints that
are live when it is sent (possibly none, in which case `reply.relay` must be true).

> Planned (v1.1): `sign_cancel` (desktop → phone) so the phone drops a request
> whose SSH client disconnected. In v1 the phone shows it until it expires; a
> late `sign_response` gets `404`.

### 6.2 Relay Worker

Desktop-authenticated requests carry:

```
X-Silo-Device: <desktop id>
X-Silo-Timestamp: <unix seconds>
X-Silo-Signature: b64u(ECDSA raw r||s over
    "silo/v1/req\n" + METHOD + "\n" + PATH + "\n" + device + "\n" + ts + "\n" + b64u(SHA-256(body)))
```

`PATH` is the URL path only (no query). Body hash of an empty body is
`SHA-256("")`. The Worker accepts only device ids listed in its `DESKTOPS`
secret (`{"<id>":"<b64u sig_pub x963>"}`) and `|now − ts| ≤ 60 s`.

- `POST /v1/push` (desktop-authenticated)

  ```json
  { "token": "<hex>", "env": "development|production", "envelope": { ... } }
  ```

  Sends APNs (token auth, ES256 JWT from `APNS_KEY_P8`/`APNS_KEY_ID`/`APNS_TEAM_ID`,
  topic `APNS_TOPIC`, `apns-push-type: alert`, `apns-priority: 10`,
  `apns-expiration: now+60`, `apns-collapse-id: envelope.id`):

  ```json
  { "aps": { "alert": { "title": "Silo", "body": "Signature request — tap to review" },
             "mutable-content": 1, "interruption-level": "time-sensitive",
             "sound": "default", "thread-id": "silo" },
    "silo": { ...envelope... } }
  ```

  Total payload ≤ 4096 bytes, else `413`. Returns `200 {"apns_id": "..."}`;
  APNs `410`/`400 BadDeviceToken` → `410`.

  Instead of `envelope` the body may carry `fetch` (§6.3); the Worker then
  sends `"silo_fetch": { ...fetch... }` in place of `"silo"`, same `aps`.

- `PUT /v1/relay/{desktopId}/stash/{id}` (desktop-authenticated, `desktopId` =
  authenticated device) – body: one envelope (≤ 64 KiB) with `envelope.id == id`
  and `envelope.from == desktopId`. Held by the desktop's Durable Object for
  **120 s**, at most 16 entries per desktop (oldest evicted). `201` stored.
- `GET /v1/relay/{desktopId}/stash/{id}` (unauthenticated; the id is a 128-bit
  random value and the envelope is E2E-encrypted) → `200` envelope or `404`.
  Entries are not deleted on read (the extension and the app may both fetch).

- `GET /v1/relay/{desktopId}/ws` (desktop-authenticated, WebSocket upgrade) –
  the desktop keeps this open; one Durable Object per desktop id.
- `POST /v1/relay/{desktopId}` (unauthenticated at the Worker; envelopes are
  E2E-authenticated) – body: one envelope (≤ 64 KiB). Forwarded as a text frame
  to the desktop WebSocket. `202` delivered · `503` desktop not connected.

The phone replies by trying `reply.endpoints` in order (2 s timeout each),
then the relay if `reply.relay` is true. A connection error, timeout or `5xx`
moves on to the next transport. A `4xx` is a final rejection: stop, no fallback.
Desktops must therefore use `5xx`/`503` for transient failures only.

### 6.3 Fetch path for large requests

APNs payloads are limited to 4096 bytes. ML-DSA-87 key blobs (2.6 KB) and SSH
login data containing them do not fit. When the push payload with the full
envelope would exceed **3800 bytes** (or the Worker answers `413`), the desktop:

1. keeps the sealed envelope available at `GET /v1/outbox/{id}` (§6.1),
2. stashes it in the relay (`PUT /v1/relay/{desktopId}/stash/{id}`) if a relay
   is configured,
3. sends `POST /v1/push` with `fetch` instead of `envelope`:

   ```json
   { "token": "...", "env": "...",
     "fetch": { "v": 1, "from": "<desktop id>", "to": "<phone id>", "id": "<request id>",
                "endpoints": ["http://100.101.102.103:7465"], "relay": true } }
   ```

The phone (extension or app) fetches the envelope from `endpoints` in order,
then the relay stash, with the same fallback rules as replies, and then
processes it exactly like an envelope that arrived in the push. `fetch` is
unauthenticated metadata: the phone only uses it to locate the envelope, and
must check that the fetched envelope's `from`/`to`/`id`/`kind` match it.

Because `fetch.endpoints` is unauthenticated, the phone contacts only
Tailscale addresses (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), `*.ts.net`
names, and hosts already stored for that desktop at pairing. The relay URL is
never taken from the notice, only from pairing or a user override. A `2xx`
whose body is not a valid envelope counts as a transient failure: try the next
source.

## 7. Classifying data to sign

The phone parses `data` itself:

- **SSHSIG** (git/`ssh-keygen -Y sign`): `"SSHSIG"` (6 bytes) ‖ string namespace ‖
  string reserved ‖ string hash_algorithm ‖ string H(message). Show namespace
  (`git` → "Git commit/tag signature").
- **SSH user auth**: string session_id ‖ byte 50 ‖ string user ‖ string service
  ‖ string `"publickey"` or `"publickey-hostbound-v00@openssh.com"` ‖ bool TRUE
  ‖ string algorithm ‖ string public key blob ‖ (hostbound only) string server host key.
  Show `user`, and the host key fingerprint (from hostbound or `session_bind`),
  mapped to a known name when it matches a built-in table (github.com, gitlab.com, …).
- Anything else: **Unknown data**, shown with a warning.

`string` = uint32 big-endian length ‖ bytes.

## 8. SSH encodings

- Public key blob: string `"ecdsa-sha2-nistp256"` ‖ string `"nistp256"` ‖ string Q (65 bytes x963).
- Signature blob: string `"ecdsa-sha2-nistp256"` ‖ string( mpint r ‖ mpint s ),
  signature over `SHA-256(data)`. mpint: big-endian, minimal, with a leading
  0x00 when the high bit is set.
- Fingerprint: `"SHA256:" + base64(SHA-256(blob))` without padding.

### 8.1 `ssh-mldsa-87` (optional)

Per draft-sfluhrer-ssh-mldsa (the encoding Secretive uses):

- Public key blob: string `"ssh-mldsa-87"` ‖ string pk (2592 bytes, FIPS 204 encoding).
- Signature blob: string `"ssh-mldsa-87"` ‖ string sig (4627 bytes): pure
  ML-DSA-87 (FIPS 204 `ML-DSA.Sign`) over `data` itself, empty context.
  Hedged (randomized) signing is fine; verifiers must not expect determinism.
- Generated in the Secure Enclave (`SecureEnclave.MLDSA87`, iOS 26+), with the
  same `biometry` / `presence` policies as P-256 keys.

**Compatibility warning (show in the app when creating such a key).** As of
December 2026, stock OpenSSH (10.x) only ships its own hybrid
`ssh-mldsa44-ed25519@openssh.com` and does **not** accept `ssh-mldsa-87`; nor do
GitHub, GitLab or Bitbucket. Such a key works only with clients and servers
that implement the draft (some patched or third-party SSH stacks). Git commit
signing through `ssh-keygen -Y sign` needs an `ssh-keygen` that understands the
key type. Keep a P-256 key for everyday use.
