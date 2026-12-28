# Silo protocol v1

Silo turns an iPhone into an SSH agent backend. SSH private keys are generated
inside the iPhone Secure Enclave and never leave it. A desktop agent
(`silo-agent`, Go, macOS + Windows) speaks the OpenSSH agent protocol locally
and forwards every signature request to the phone, where the user approves it.

```
ssh / git ─► silo-agent ──(1) push via relay ─────────► APNs ─► iPhone
                 ▲                                               │
                 └──(2) response: Tailscale direct (preferred) ──┘
                     or relay Worker WebSocket (fallback)
```

The relay is **untrusted**: every message between desktop and phone is
end-to-end encrypted and signed. The relay stores only phone push
registrations (§6.7); large requests may sit there, encrypted, for up to 120 s.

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
| SSH keys | Secure Enclave: `ecdsa-sha2-nistp256` (default) and `ssh-mldsa-87` (optional, post-quantum, iOS 26+). Software (optional, extractable): `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`. See §8. |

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

`kind` ∈ `sign_request`, `sign_response`, `pair_confirm`, `pair_ack`, `phone_update`, `pair_revoke`, `relay_update`.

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
- Desktops never learn the phone's APNs token. The phone registers it with
  the relay itself and hands each paired desktop a signed push grant (§6.5).
- Unpairing is mutual: the side that unpairs sends `pair_revoke` (§4.5) and,
  on the phone, also revokes the grant at the relay (§6.5).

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
    "session_bind": { "host_key": "<b64u SSH host key blob>", "forwarded": false,
                      "signature": "<b64u SSH signature blob>" },
    "local": true
  },
  "reply": { "endpoints": ["http://100.101.102.103:7465"], "relay": true }
}
```

`ctx` is advisory (desktop-supplied). The phone MUST independently classify
`data` (§7) and show that as the primary description. `ctx.process`,
`ctx.session_bind` and `ctx.local` are optional (§4.1.2).

**Which desktop.** The phone identifies the sender by the envelope's
authenticated `from`, and shows the name stored **at pairing** plus that
desktop's fingerprint (§5) as the primary label. `ctx.desktop` is never used
as the label; if it differs from the stored name it is shown only as a
secondary "reports itself as …" line with a warning style. Desktops paired in
the last 7 days carry a "new" badge on every request. The phone drops
`sign_request`s from desktops whose pairing is not confirmed (§5) or that it
has unpaired.

The envelope `id` is the request id. The phone must ignore requests where
`now > expires`.

#### 4.1.1 Actions: `ctx.action` (v1.1)

An **action** is a named command the desktop owner defined in advance, which
needs an SSH login to run: a command on a server (via `ssh`) or a git
`pull` / `fetch` / `push` against an SSH remote (via `git`). A local caller (a
person, a script, an AI coding agent) starts one by name with
`silo-agent action run <name>`. The phone then shows **the exact command** next
to the SSH login it authorises, so the user approves "run
`git -C /srv/app pull --ff-only` on prod", not only "log in to prod".

Actions add no envelope kind. The login that the command needs is an ordinary
`sign_request` whose `ctx` carries:

```json
"action": {
  "name": "prod-pull",
  "via": "ssh",
  "host": "prod",
  "user": "deploy",
  "host_key": "SHA256:…",
  "argv": ["git", "-C", "/srv/app", "pull", "--ff-only"],
  "caller": { "pid": 4242, "name": "silo-agent", "chain": ["silo-agent", "claude", "zsh"] }
}
```

| Field | Meaning |
|---|---|
| `name` | Action name: 1–64 of `a-z 0-9 . _ -`, starting with a letter or digit. |
| `via` | `ssh`: run `argv` on `host` over SSH. `git`: run `argv` (`git pull`, `git fetch` or `git push` …) locally in `dir`; git reaches its SSH remote through this login. |
| `host`, `user` | The SSH destination as the user named it, or the git remote's host; and the login user. |
| `host_key` | Fingerprint (§8) of the server host key the desktop pinned when the action was added. |
| `argv` | The exact argument vector: the remote command (`ssh`, sent to the server shell-quoted) or the local git command (`git`). At most 64 elements, 4096 bytes. |
| `dir` | Absolute repository path (`via: git` only; absent for `ssh`). |
| `caller` | The local process that asked to run the action (as `ctx.process`). |

All fields except `dir` and `caller` are required when `action` is present.

**Desktop.**

- Actions live in the desktop's action list (`actions.json`, mode 0600), added
  with `silo-agent action add`, which resolves the destination with `ssh -G`,
  pins the server's host key from `known_hosts` (or `--host-key`) and records
  absolute `ssh` / `git` paths. Destinations behind `ProxyJump` /
  `ProxyCommand` are refused. `silo-agent action run` asks the running agent to
  start one by name (agent extension `silo-run@neechan.pro`); callers cannot
  pass a command, arguments or a host.
- The **agent process itself** spawns the command. It serves that child, and
  only that child, a one-shot SSH agent socket (in a 0700 directory; a Windows
  named pipe for the user; peers that are not the child or its descendants are
  refused) which lists only the action's key and adds `ctx.action` to its
  signatures. The agent's normal socket never sets `ctx.action`, so no other
  process can attach an action to its own login.
- ssh reads **no ssh config** (`-F none`), so nothing in the user's config can
  add keys, proxies, forwardings or a shared connection, and a denied login
  can't fall back to a key on disk. It gets: a `known_hosts` file holding only
  the pinned key (`HostKeyAlias`, `HostKeyAlgorithms` of that key,
  `StrictHostKeyChecking=yes`), the action key only (`IdentitiesOnly`,
  `IdentityAgent` = the one-shot socket), public-key authentication only,
  `BatchMode`, `ControlMaster=no`, `ControlPath=none`, `ForwardAgent=no`,
  `ClearAllForwardings=yes`, `PermitLocalCommand=no`, `RequestTTY=no`.
- `via: git` runs `git` with `GIT_SSH_COMMAND` set to that ssh,
  `GIT_ALLOW_PROTOCOL=ssh` (no other transport, so no login-less fetch) and no
  inherited `GIT_*` variables. Only `pull`, `fetch` and `push` are allowed,
  with no git options before the subcommand: each needs the login, so nothing
  runs before the user approves.
- Each run may make a limited number of logins (default 1 for `ssh`, 3 for
  `git`, configurable), has a time limit (default 10 minutes, approval
  included) and ends with its whole process group. Each run writes audit lines
  (action, caller, logins, exit status) to the agent log.
- `silo-agent action run` prints the child's output (the last 256 KiB) and
  exits with its status (`--json` for the full result).

**Phone.**

- Shows the action as the primary description: "**Mac Studio** wants to run
  `git -C /srv/app pull --ff-only` on **prod** as **deploy**", with `caller`
  as a secondary line, together with the classification of `data` (§7), which
  stays authoritative for *where* the signature logs in.
- Cross-checks the action against `data`: it must be SSH user auth, its user
  must equal `action.user`, and the server host key (hostbound data, else
  `session_bind`) must match `action.host_key`. On a mismatch, or when the host
  key is unknown, it shows the request as a plain login with a warning and
  **without** the action, never as the action.
- An approval is a normal `sign_response`; nothing else is sent.

**What this guarantees.** The approval gates the login, so a caller can't run
an action on the server without the user seeing its command first, a denial
leaves ssh no other way in, and a caller that uses the agent socket directly
gets a plain, actionless login request. `ctx.action` is still desktop-supplied:
code that can replace `silo-agent` or its action list as the same user can show
one command and run another. To have the server enforce the command, restrict
the action's key in `authorized_keys`, e.g.
`restrict,command="git -C /srv/app pull --ff-only" ecdsa-sha2-nistp256 AAAA…`
(`silo-agent action add` prints this line).

**Compatibility.** Apps that predate this section ignore the unknown `action`
field and show a plain login. Phones that support it list `"action"` in an
optional `features` array in `pair_confirm` and `phone_update` (§4.3, §4.4).
Each name is 1–32 characters of `a-z 0-9 . _ -`. Desktops store up to 16 such
names as announced, known or not, so an upgraded desktop knows features it
could not use before; other names are ignored. A desktop that predates
`features` drops them all, so the phone repeats them: it sends a
`phone_update` to every confirmed desktop whose last announcement (or the
`pair_confirm`) is 3 days old or more, and again whenever its features
change. `silo-agent action add` and `run` warn when the phone holding the
action's key does not list it.

> Planned: actions that need no SSH login (local scripts) would need their own
> approval message (`action_approve`). An approval like that is enforced by
> nothing but the desktop, and needs a relay update for the new kind, so it is
> left out of v1.1.

#### 4.1.2 Origin: `session_bind` and `local`

- `session_bind.forwarded` is true once **any** client has asked to bind the
  agent connection for forwarding, even if that bind was refused: from then on
  requests may come from the remote host, including logins to a further host.
- `session_bind.signature` is the server's signature blob over the session id,
  from OpenSSH's `session-bind@openssh.com`. It is present only when the bind is
  for the session id in `data`. The phone can then check for itself that the
  server holding `host_key` takes part in the session being signed.
- `local` is true only when the agent has positive evidence that the request
  comes from a process on the desktop: the connection was never bound for
  forwarding, and either the login matches a bind, or there was no bind attempt
  and the client process is known. An `ssh` client that asks for anything but a
  login is forwarding for a remote host (OpenSSH before 8.9 doesn't bind).
  Absent means unknown.

All three are still the desktop's word, except what `signature` proves.
Older phones ignore the new fields.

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
    "id": "<device id>", "name": "Alice's iPhone",
    "kem": "<b64u x963>", "sig": "<b64u x963>"
  },
  "keys": [ { "name": "GitHub", "blob": "<b64u SSH public key blob>", "policy": "user_presence" },
            { "name": "Legacy", "blob": "<b64u>", "policy": "user_presence", "storage": "software" } ],
  "grant": { "v": 1, "phone": "<phone id>", "desktop": "<desktop id>", "iat": 1764800000, "sig": "<b64u>" }
}
```

`grant` (§6.5) is absent if the phone could not register with the relay (no
relay configured, relay unreachable, or a relay that cannot push to this app).
The desktop then has no push path for that phone and fails sign requests with a
clear error until a `phone_update` brings a grant.

### 4.4 `phone_update` (phone → desktop)

Same shape as `pair_confirm` without `secret`. Sent when keys change or a new
grant is issued. Replaces the stored phone record, key list **and grant**: the
phone always includes its current grant for that desktop, and an absent
`grant` means the desktop no longer has a push path (consistent with §3.4).

Key `storage`: `secure_enclave` (default when absent) or `software` (§8.2).
The desktop shows software keys as "software key, not hardware-protected".

Key `policy` (how the phone authorises each use; the desktop only displays it):

| Value | Meaning | Secure Enclave access control |
|---|---|---|
| `user_presence` (default) | Face ID / Touch ID, falling back to the device passcode. Survives biometric enrolment changes. | `.privateKeyUsage` + `.userPresence` |
| `biometry` | Face ID / Touch ID only, **strict**: bound to the biometrics enrolled when the key was created. Adding or removing a fingerprint, adding an alternate appearance or resetting Face ID **permanently invalidates the key**. Protects against someone who knows the passcode enrolling their own biometrics. | `.privateKeyUsage` + `.biometryCurrentSet` |
| `presence` | Device unlocked + tap "Approve" in the notification; no app launch, no biometric prompt. | `.privateKeyUsage`, `WhenUnlockedThisDeviceOnly` |

For `user_presence` and `biometry` an evaluated authentication may be reused for
a user-set window while the app is alive. Only `presence` keys can be approved
from the notification without opening the app. The phone detects invalidated
`biometry` keys (biometric domain state differs from the one recorded at key
creation) and tells the user to create a new key and replace it on their
servers, instead of showing a generic signing error. Receivers treat an unknown
policy as an error (`400`).

A key with `"policy": "presence"` may also carry `"timed": true`: a **"Face ID,
then timed"** key (§4.4.1). It is a flag and not a policy value because desktops
that predate it would reject the whole key list. They show "tap to approve".

#### 4.4.1 Timed approvals

For a `timed` key the phone may offer, next to "approve once", to approve
matching requests for a time, at most 4 hours. The user picks which times the app
offers (1, 5, 15 and 60 minutes at first). "Once" is preselected unless the user
chose another default in the app's settings; a default never skips the approval. The notification extension
then signs them, since the app is normally in the background.

**Weaker than the Face ID policies.** An extension can't show Face ID, so the
key's access control is that of `presence`, and only the app asks for Face ID or
the passcode. The app MUST say that these keys are less secure where they are
created, imported and shown. Other keys can't be converted, and never get a
timed approval.

A timed approval:

- starts only after a fresh Face ID / passcode check (never a reused one), and
  only once the request it was started from has been signed and delivered;
- covers one desktop, one key and one scope. The scope is what the phone derived
  from `data`: **Git signing** (SSHSIG, namespace `git`), or **SSH login** as one
  user to one server host key;
- ends at its time limit by wall clock *or* by time since boot, whichever comes
  first; on a restart; when the user revokes it (app or notification); and when
  the key is deleted or the desktop is unpaired, paired again or reset.

A request is signed automatically only if an active approval matches and:

- the phone is unlocked (the key is `WhenUnlockedThisDeviceOnly`);
- `ctx.local` is true, `forwarded` isn't, and there is no `ctx.action`;
- for logins, `session_bind.signature` verifies with `host_key` over the session
  id in `data`, and matches the host key in `data` if it is hostbound. RSA host
  keys aren't supported;
- for Git signatures there is no `session_bind` at all.

Anything else is shown for approval as usual. Every automatic signature is
recorded before it is sent and shown as a silent notification with "Revoke".

**What it doesn't protect against.** While an approval is active, any program on
that desktop, including malware, can use the key within the scope. For Git the
phone sees only a hash, so the approval covers every commit and tag, in any
repository. `local` is the desktop's claim. Approvals aren't tied to a terminal
session: the phone couldn't verify that.

### 4.5 `pair_revoke` (either direction)

```json
{ "reason": "unpaired" }
```

Sent by whichever side unpairs, to the other side:

- **Phone → desktop**: delivered like a `sign_response` (endpoints, then
  relay). The desktop removes the phone and its keys (they disappear from the
  agent's key list), fails that phone's pending sign requests, deletes its
  grant, and answers `202`. The phone also revokes the desktop's grant at the
  relay.
- **Desktop → phone** (`silo-agent unpair`): pushed through the relay if the
  desktop holds a grant. The phone removes the desktop and any stored requests
  from it.

The sender forgets the other side **immediately** and keeps only a tombstone
(peer id, KEM and signing public keys, endpoints, relay) to deliver the
`pair_revoke`, retrying on activation or reconnect until it is acknowledged
(`202`, or `404`/`401` meaning "already unknown") or 7 days pass; each retry is
re-sealed with a fresh timestamp. Independently of delivery, a side that has
unpaired MUST drop every envelope from that peer (it no longer knows the
peer's key, so verification fails as for any unknown sender).

### 4.6 `relay_update` (desktop → phone)

```json
{ "relay": "https://relay.example.com",
  "reply": { "endpoints": ["http://100.101.102.103:7465"], "relay": true } }
```

The desktop moves to another relay, or stops using one (`relay` absent),
without re-pairing (`silo-agent relay set <url|off>`). `reply` says how the
phone answers, as in `sign_request`; `reply.relay` refers to the **new** relay.
With backup relays (v1.2) it also carries the whole list in `relays` (§6.8).

Desktop:

- Pushes it through its **previous** relay, with the grant the phone gave it
  there, to every phone that holds a grant. A phone without a grant cannot be
  told and must be paired again.
- Switches its own relay WebSocket to the new relay at once.
- Retries an undelivered `relay_update` through the previous relay
  (re-sealed each time) at startup and on relay reconnect, for 7 days, until the
  push succeeds (`200`) or the previous relay reports the phone or grant gone
  (`404` / `403` / `410`: that phone must be paired again).
- The move of one phone is complete when its next `phone_update` arrives;
  with `relay` absent, as soon as the push succeeded.

Phone:

- Accepts it only from a confirmed, paired desktop, verified like any envelope
  (§3.3), and ignores it unless its envelope `ts` is newer than the last applied
  `relay_update` from that desktop.
- `relay`, when present, must be `https` with a host (the rule for the pairing
  link, §5); otherwise the message is rejected (`400`).
- Applies it: stores the new relay (or none) for that desktop, replaces the
  stored endpoints with `reply.endpoints` when that list is non-empty, and drops
  the stored grant.
- Then, in the app (the notification extension only applies the record change
  and asks the user to open Silo):
  1. `GET /v1/info` and registration at the new relay (§6.5), and a new grant
     if that relay can notify this app;
  2. a `phone_update` carrying the new grant (or none), delivered to
     `reply.endpoints`, then the new relay if `reply.relay`;
  3. revocation of that desktop's grants at the previous relay, and
     unregistering there if no other desktop uses it (§6.5).

The relay URL arrives end-to-end authenticated from a paired desktop, so it
has the same standing as the one in the pairing link: the relay is the
desktop's choice (§6.4).

## 5. Pairing

Pairing has a **human confirmation on both screens** using a short
authentication string (SAS), so a captured QR code or a phishing QR cannot
silently pair a foreign device.

**Fingerprint** of a device = uppercase hex of `SHA-256(sig_pub_x963)[0:8]`
in four dash-separated groups, e.g. `6020-0D67-F930-6555`.

**SAS** = first 4 bytes of
`SHA-256("silo/v1/sas\n" + desktop_id + "\n" + phone_id + "\n" + b64u(secret))`
as a big-endian uint32, `mod 1_000_000`, zero-padded to 6 digits, shown as
`823 662`. Vectors: `proto/vectors/pairing.json`.

1. `silo-agent pair` generates `secret` (**16** random bytes, single use, 5 min
   expiry), prints the desktop's name and **fingerprint**, and shows a QR code
   (drawn in the terminal; `--png` opens it as an image with the Silo logo)
   containing the **pairing link** `silo://p/<b64u(bytes)>` (~175 characters):

   | Bytes | Field |
   |---|---|
   | 1 | version `0x02` |
   | 1 | flags: bits 0–1 relay (0 none · 1 default `https://silo-relay.neechan.pro` · 2 custom URL follows), bit 2 endpoint follows, bits 4–5 OS (0 unknown · 1 darwin · 2 windows · 3 linux) |
   | 4 | `exp`, uint32 big-endian unix seconds |
   | 16 | `secret` |
   | 33 | `sig` public key, compressed P-256; the desktop `id` is `deviceID(sig)` |
   | 33 | `kem` public key, compressed P-256 |
   | 1+n | `name` (length byte, UTF-8, ≤ 64 bytes) |
   | 1+n | custom relay URL (only if relay = 2; length byte, ≤ 200 bytes) |
   | 1+n | one endpoint URL (only if bit 2; length byte, ≤ 200 bytes) |

   Unknown flag bits, a different version, invalid points or trailing bytes
   are rejected. The QR carries at most one endpoint (preferably a Tailscale
   IPv4 address); the phone receives the live endpoint list with every
   request. Vectors: `proto/vectors/pairing_compact.json` (deterministic: every
   implementation must produce exactly these links).

2. The phone checks `id == deviceID(sig)` and shows the desktop's name and
   fingerprint with the warning "Only pair computers you own. Check that this
   fingerprint matches the one shown by `silo-agent pair`." When the user taps
   Pair, the phone requires **biometric** authentication
   (`.deviceOwnerAuthenticationWithBiometrics`; the device passcode alone is
   not accepted, matching Apple's Stolen Device Protection). Only on devices
   with no biometrics enrolled does it fall back to the passcode, with a
   warning. It then registers with the relay (§6.5) if one is given, signs a
   grant, sends `pair_confirm` (endpoints first, relay fallback) and shows
   "Confirm on your computer: **823 662**". The desktop is stored as
   **unconfirmed**.
3. The desktop accepts a `pair_confirm` only if `env.from == phone.id ==
   deviceID(phone.sig)`, `sig` verifies with `phone.sig`, and `secret` matches
   in constant time, is unexpired and unused. It does **not** store the phone
   yet: it marks the pairing session as awaiting confirmation.
4. `silo-agent pair` prints: `Phone "Alice's iPhone" (fingerprint
   9B18-5973-2A8B-DA0E) wants to pair. Code: 823 662. Does your phone show the
   same code? [y/N]`. Anything but `y`/`yes` declines. The prompt times out
   after 120 s (decline). `--yes` skips the prompt for scripted setups and
   prints a warning.
5. On **yes** the desktop stores the phone and its keys; on decline or timeout
   it discards it. Either way the secret is spent.
6. The phone learns the result:
   - **Direct** (inbox HTTP): the `POST /v1/inbox` for `pair_confirm` is held
     open until the decision (≤ 125 s): `200 {"paired":true}`, `403
     {"error":"declined"}` or `408 {"error":"not confirmed in time"}`.
   - **Always**, if the phone sent a grant: the desktop also pushes a
     `pair_ack` envelope (desktop → phone) with `{"status":"paired"}` or
     `{"status":"declined"}`. This is how a phone that paired through the
     relay learns the outcome.

   The phone marks the desktop confirmed on `200` / `paired`, removes it on
   `403` / `declined`, and removes an unconfirmed desktop after 10 minutes
   without an answer.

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

Envelopes arriving over the relay WebSocket are rate-limited **per sender**:
after the cheap shape check and signature verification, envelopes from a
paired phone use that phone's own bucket (default 20/s, burst 40); everything
else (unknown `from`, bad signature, `pair_confirm`) shares one small bucket
(default 5/s, burst 10). Junk aimed at a desktop id therefore can't crowd out
the paired phones' replies.

Rate limiting and overload use **`503` with `Retry-After`**, never `429`. A `4xx`
is final for the phone (§6.2), so a throttled phone must still be able to fall
back to the relay.

The listening addresses follow Tailscale: the desktop rebinds when its tailnet
addresses appear or change, and each `sign_request` carries the endpoints that
are live when it is sent (possibly none, in which case `reply.relay` must be true).

> Planned (v1.1): `sign_cancel` (desktop → phone) so the phone drops a request
> whose SSH client disconnected. In v1 the phone shows it until it expires; a
> late `sign_response` gets `404`.

### 6.2 Relay API

The relay is a small HTTPS service with two interchangeable implementations
that MUST behave identically (enforced by the conformance suite in
`proto/go/relaytest`):

- `relay/` – Cloudflare Worker + Durable Objects (runs the public instance,
  `https://silo-relay.neechan.pro`).
- `relayd/` – a self-hostable Go server (single binary / container).

#### Device authentication

Desktops and phones authenticate requests with their signing key:

```
X-Silo-Device: <device id>
X-Silo-Key: <b64u sig_pub x963>
X-Silo-Timestamp: <unix seconds>
X-Silo-Signature: b64u(ECDSA raw r||s over
    "silo/v1/req\n" + METHOD + "\n" + PATH + "\n" + device + "\n" + ts + "\n" + b64u(SHA-256(body)))
```

The relay checks `deviceID(X-Silo-Key) == X-Silo-Device` (ids are
self-certifying, so no registry is needed), `|now − ts| ≤ 60 s`, and the
signature. `PATH` is the URL path only. An empty body hashes as `SHA-256("")`.
All failures return the same `401 {"error":"unauthorized"}`.

In **private** mode (§6.4) desktop-authenticated endpoints additionally require
the device id to be on the relay's allowlist; a desktop that is not listed gets
the same `401`.

Status codes not listed per endpoint below: `POST /v1/push` on a relay with
`push: none` → `503`; `POST /v1/phones/revoke` or `DELETE /v1/phones` from an
unregistered phone → `404`; `POST /v1/relay/{desktopId}` whose envelope has
`to != desktopId` → `400`. Revocation compares strictly: a grant is revoked
when `iat < before` (phones send `before = now + 1`).

#### Endpoints

| Method & path | Auth | Purpose |
|---|---|---|
| `GET /v1/health` | – | `200 {"ok":true}` |
| `GET /v1/info` | – | Relay capabilities (below) |
| `POST /v1/phones` | phone | Register / refresh the phone's APNs token (§6.5) |
| `DELETE /v1/phones` | phone | Remove the phone's registration and all its state |
| `POST /v1/phones/revoke` | phone | Revoke grants for one desktop (§6.5) |
| `POST /v1/phones/claim` | phone | Start reclaiming a token held by another phone (§6.5) |
| `POST /v1/phones/claim/confirm` | phone | Finish the claim with the pushed nonce |
| `POST /v1/push` | desktop | Wake a phone (inline envelope or fetch notice) |
| `GET /v1/relay/{desktopId}/ws` | desktop (= `desktopId`) | WebSocket that receives phone → desktop envelopes |
| `POST /v1/relay/{desktopId}` | – | Phone → desktop envelope (E2E-authenticated) |
| `PUT /v1/relay/{desktopId}/stash/{id}` | desktop (= `desktopId`) | Stash a large request (§6.3) |
| `GET /v1/relay/{desktopId}/stash/{id}` | – | Fetch a stashed request |
| `GET /v1/relay/{desktopId}/status` | phone | Whether the desktop's WebSocket is attached |

`GET /v1/info`:

```json
{ "v": 1, "impl": "silo-relayd", "version": "0.3.0",
  "mode": "public",                         // public | private
  "push": "upstream",                       // direct | upstream | none
  "upstream": "https://silo-relay.neechan.pro",   // only when push = upstream
  "apns_topics": ["pro.neechan.silo"],    // bundle ids this relay can wake
  "stash_ttl": 120 }
```

For `push: upstream`, `apns_topics` reports the upstream's topics. A phone
whose bundle id is not in `apns_topics` warns the user that this relay can't
send it notifications (requests then only arrive while the app is open).

**`POST /v1/push`** (desktop):

```json
{ "phone": "<phone id>", "grant": { ...§6.5... }, "envelope": { ... } }
{ "phone": "<phone id>", "grant": { ...§6.5... }, "fetch": { ...§6.3... } }
```

Exactly one of `envelope` / `fetch`. The relay validates the grant (§6.5),
looks up the phone's token and sends APNs (token auth, ES256 JWT, topic = the
registered app, `apns-push-type: alert`, `apns-priority: 10`,
`apns-expiration: now+60`, `apns-collapse-id: <envelope or fetch id>`):

```json
{ "aps": { "alert": { "title": "Silo", "body": "Signature request — tap to review" },
           "mutable-content": 1, "interruption-level": "time-sensitive",
           "sound": "default", "thread-id": "silo" },
  "silo": { ...envelope... } }          // or "silo_fetch": { ...fetch... }
```

`200 {"apns_id":"…"}` · `400` malformed · `403` grant invalid or revoked ·
`404` phone not registered · `410` APNs says the token is gone (the relay then
deletes the registration) · `413` payload > 4096 bytes · `502` other APNs error.
`envelope.from` / `fetch.from` must equal the authenticated desktop (`403`).

**WebSocket, relay POST and stash** behave as before: the WebSocket for
`desktopId` is held by exactly one connection (a new one replaces the old with
close code 1012); `POST /v1/relay/{desktopId}` takes one envelope ≤ 64 KiB with
`to == desktopId` and returns `202` delivered / `503` not connected; stash
entries live 120 s, at most 16 per desktop, oldest evicted, not deleted on read.

**`GET /v1/relay/{desktopId}/status`** (added in v1.1; any authenticated device,
in practice a phone; no body). `200 {"connected":true}` when a WebSocket for
`desktopId` is attached right now (the condition under which
`POST /v1/relay/{desktopId}` answers `202` rather than `503`), otherwise
`200 {"connected":false}`; nothing else is in the body. Missing or bad
authentication → the usual `401`; a malformed `desktopId` → `404`, as on the
other `/v1/relay/{desktopId}` routes; over the limit (§6.6) → `429` with
`Retry-After`. It is answered locally in every push mode (`push: upstream`
included: WebSockets are local, so it is never forwarded) and creates or
disturbs no WebSocket state. It reveals nothing beyond what
`POST /v1/relay/{desktopId}` already shows by answering `202` or `503`, so
authentication is there for per-device rate limits and accountability, not
secrecy. A relay that predates v1.1 answers `404`; clients must treat that as
"unknown", not as "disconnected".

The phone replies by trying `reply.endpoints` in order (2 s timeout each),
then the relay if `reply.relay` is true (each of the desktop's relays in order
when it has backups, §6.8). A connection error, timeout or `5xx`
moves on to the next transport. A `4xx` is a final rejection: stop, no fallback.
Desktops must therefore use `5xx`/`503` for transient failures only.

When both are available, the phone may start on the relays while an endpoint is
still unanswered (the app does after 300 ms); the first `2xx` wins. The desktop may
then receive the same envelope twice and must accept it only once. It checks for a
repeat (§3.3) before anything else that depends on the request, so a later copy always
gets `409`, never `404`. A `409` from an endpoint may therefore mean that the relay's
copy came first: once the relays have been started, the phone waits for their answer
before treating it as a rejection. Every other `4xx` stays final. Repeats are normal,
so a desktop must not count `409` towards a lockout.
The user can turn endpoints off; the phone then uses them only for pairing and for
desktops without a relay.

### 6.3 Fetch path for large requests

APNs payloads are limited to 4096 bytes. ML-DSA-87 key blobs (2.6 KB) and SSH
login data containing them do not fit. When the push payload with the full
envelope would exceed **3800 bytes** (or the Worker answers `413`), the desktop:

1. keeps the sealed envelope available at `GET /v1/outbox/{id}` (§6.1),
2. stashes it in the relay (`PUT /v1/relay/{desktopId}/stash/{id}`) if a relay
   is configured,
3. sends `POST /v1/push` with `fetch` instead of `envelope`:

   ```json
   { "phone": "<phone id>", "grant": { ... },
     "fetch": { "v": 1, "from": "<desktop id>", "to": "<phone id>", "id": "<request id>",
                "endpoints": ["http://100.101.102.103:7465"], "relay": true } }
   ```

The phone (extension or app) fetches the envelope from `endpoints` in order,
then the relay stash (the stash at each relay in order, with backups, §6.8),
with the same fallback rules as replies, and then
processes it exactly like an envelope that arrived in the push. `fetch` is
unauthenticated metadata: the phone only uses it to locate the envelope, and
must check that the fetched envelope's `from`/`to`/`id`/`kind` match it.

`fetch` travels **unencrypted** through the relay and APNs. To keep the
desktop's network addresses (e.g. its Tailscale IPs) out of them, the desktop
sends `"endpoints": []` whenever the relay stash succeeded, and names its
endpoints only when the stash failed and the outbox is the only source. The
field is always present (possibly empty); this is an exception to the
omit-empty rule of §3.4, for compatibility with relays that validate it.

Because `fetch.endpoints` is unauthenticated, the phone contacts only
Tailscale addresses (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), `*.ts.net`
names, and hosts already stored for that desktop at pairing. The relay URL is
never taken from the notice, only from pairing or a user override. A `2xx`
whose body is not a valid envelope counts as a transient failure: try the next
source.

### 6.4 Relay modes and self-hosting

**Access mode**

- `public` (default): any desktop or phone may use the relay; abuse is bounded
  by grants (§6.5) and rate limits (§6.6).
- `private`: desktop-authenticated endpoints require the desktop id to be on an
  allowlist (Worker: `DESKTOPS` secret, a JSON array of ids or the legacy
  `{"<id>":"<key>"}` object; relayd: `allowed_desktops`). Phones may always
  register, but grants are only honoured for allowlisted desktops.

**Push mode**

- `direct`: the relay holds an APNs auth key (`.p8`, key id, team id) and the
  topic(s) it may push to. Use this for the public instance, or for a
  self-hosted relay paired with **your own build** of the app (own bundle id).
- `upstream`: for self-hosters who use the **official** app. The relay keeps
  WebSockets, stash and rate limits local, and forwards `POST /v1/push`,
  `POST|DELETE /v1/phones` and `POST /v1/phones/{revoke,claim,claim/confirm}` **verbatim** (method,
  path, all `X-Silo-*` headers, body) to `upstream + path`, returning the
  upstream's status and body. The upstream verifies the device signatures and
  grants itself, so the forwarding relay needs no secrets. Desktops on an
  upstream-mode relay SHOULD send only `fetch` pushes, so the upstream never
  sees even ciphertext.
- `none`: no notifications. Requests arrive only while the app is open.

The upstream applies its limits per device id; per-IP limits on authenticated
endpoints must be generous enough for one relay forwarding many devices.

**Configuring clients**

- Desktop: `silo-agent init --relay https://relay.example.com` (default
  `https://silo-relay.neechan.pro`, `--relay off` for none). The URL travels in the
  pairing QR, and the phone registers there automatically.
- Phone: uses the relay from each desktop's pairing data and shows it
  (read-only) on the desktop's detail screen with its `/v1/info`. The relay is
  the desktop's choice, because the desktop is the one that pushes through it,
  so the phone does not override it. To change it, the desktop runs
  `silo-agent relay set <url|off>`, which tells every phone with a grant through
  the old relay (`relay_update`, §4.6). Phones without a grant, or that the old
  relay can no longer reach, must be paired again. Backup relays: §6.8.

### 6.5 Phone registration and push grants

**Registration.** `POST /v1/phones` (phone-authenticated):

```json
{ "token": "<hex APNs token>", "env": "development|production", "topic": "pro.neechan.silo" }
```

The relay stores `phone id → {sig_pub, token, env, topic, updated}`. Rules:
the first registration of a phone id fixes its `sig_pub` (later requests must be
signed by the same key, which the self-certifying id already guarantees); a
token may belong to only one phone id (`409` if another phone holds it); `topic`
must be one the relay (or its upstream) can push to (`422` otherwise). The
phone re-registers whenever its token changes and at least every 30 days.
`200 {"registered":true}`.

**Reclaiming a token (`409`).** If the token is held by another phone id
(e.g. after "Reset Silo" while offline left a stale registration), the phone
proves it receives pushes for that token:

1. `POST /v1/phones/claim` (phone-authenticated), same body as registration.
   The relay sends a **background** push (`apns-push-type: background`,
   `apns-priority: 5`, payload `{"aps":{"content-available":1},
   "silo_claim":{"nonce":"<b64u 16 bytes>"}}`) to that token and answers `202`.
   At most 3 claims per phone id per hour.
2. The app, which is in the foreground during this flow, receives the push and
   calls `POST /v1/phones/claim/confirm` (phone-authenticated)
   `{"nonce":"…"}` within 120 s. The relay then deletes the old registration
   (and its revocations) and registers the token to the claiming phone: `200`.
   Wrong, expired or foreign nonce: `403`.

**Grant.** The phone authorises one desktop to wake it:

```json
{ "v": 1, "phone": "<phone id>", "desktop": "<desktop id>", "iat": 1764800000,
  "sig": "<b64u raw ECDSA r||s>" }
```

`sig` is made with the phone's signing key over
`"silo/v1/grant\n" + phone + "\n" + desktop + "\n" + decimal(iat)`.
On `POST /v1/push` the relay requires: `grant.phone == body.phone`,
`grant.desktop ==` the authenticated desktop, the phone is registered, `sig`
verifies with the registered `sig_pub`, and the grant is not revoked. Grants
don't expire; they are bound to the phone's key and revocable.

**Revocation.** `POST /v1/phones/revoke` (phone-authenticated)
`{ "desktop": "<desktop id>", "before": 1764900000 }` rejects that desktop's
grants with `iat < before`. The phone sends it when it unpairs a desktop.
Re-pairing issues a grant with a newer `iat`.

**Unregistering.** When no paired desktop uses a relay any more (after
unpairing, a `relay_update`, or a pairing that was never confirmed), the phone
sends `DELETE /v1/phones` there. `200`, or `404` (already gone), ends it, and
queued revocations for that relay are dropped: the registration, and with it
every grant, is gone. Transient failures (`5xx`, unreachable, `429`) are
retried on later activations. The phone skips relays it registered at in the
last 10 minutes, so a pairing in progress keeps its registration. Users can
also forget a relay by hand; forgetting one that desktops still use unpairs
those desktops first.

### 6.6 Relay limits (defaults)

| Scope | Limit |
|---|---|
| Push per desktop | 120 / hour (burst 30) |
| Push per phone | 240 / hour |
| Registrations per IP | 20 / hour |
| WebSocket connects per desktop | 30 / hour |
| Stash PUT per desktop | 120 / hour |
| Unauthenticated requests per IP | 60 / minute |
| Status checks per device | 60 / minute |

Over a limit: `429` with `Retry-After` (the relay is the last transport, so
there is nothing to fall back to). Implementations may make these configurable.

### 6.7 What a relay stores

Persistently: per registered phone, its id, signing public key, APNs token,
environment, topic, revocations and timestamps. Registrations are deleted on
`DELETE /v1/phones`, on an APNs `410`, or after 180 days without a refresh.
Transiently: stashed envelopes (≤ 120 s, E2E-encrypted) and open WebSockets.
Never: plaintext, SSH keys or anything that identifies the servers you sign in
to. Request logs, if kept, must not contain bodies or signatures.

### 6.8 Backup relays (v1.2)

A desktop may use up to **three** relays: a **primary** and up to two
**backups**, kept in order. Relays need no changes: each one works on its own
as in §6.2–§6.5, and a grant (§6.5) names no relay, so the same grant works at
every relay where the phone is registered.

**Desktop.**

- `relays` = the primary followed by the backups, `https` URLs with a host,
  pairwise distinct after normalisation (lower-case scheme and host, the port
  compared as a number with the default port dropped, no trailing slash).
  Hosts must be ASCII: write an internationalised name in its `xn--` form.
  Two URLs that reach the same relay under different names (aliases) can't be
  detected; don't list a relay twice. Configured with `silo-agent relay set URL
  [URL…]` (replaces the list; the first URL is the primary), `relay add URL`
  (appends a backup) and `relay remove URL`. `init --relay` sets the primary.
- Keeps a WebSocket (§6.2) open to **every** relay in the list, so a reply that
  arrives through any of them is delivered at once.
- **Push with failover:** `POST /v1/push` goes to the relays in order. A
  connection error, timeout, `5xx`, `429`, `401`, `403`, `404` or `410` moves on
  to the next relay (the phone may not be registered there yet, that relay may
  be down or throttled, or a private relay may not list this desktop). `2xx`
  stops. Any other `4xx` is not retried elsewhere (`413` switches to the fetch
  path, §6.3). When every relay fails, the push fails with the first relay's
  error.
- **Fetch path:** for a large request the desktop stashes the envelope at the
  relay it is about to push through, then pushes the `fetch` notice there; on
  failover the next relay gets its own stash first. `fetch.relay` keeps its v1
  meaning ("a relay stash may hold it"); the notice does not say which relay.
- Every desktop → phone push (`sign_request`, `pair_ack`, `pair_revoke`,
  `relay_update`) uses the same failover.
- Tombstones (§4.5) and pending `relay_update`s (§4.6) keep the relay list in
  force when they were created.

**Telling the phone.** Phones that support backups list `"relays"` in
`features` (§4.3, §4.4; see §4.1.1 for how features work). `relay_update`
(§4.6) gains an optional `relays` array:

```json
{ "relay": "https://relay.example.com",
  "relays": ["https://relay.example.com", "https://backup.example.net"],
  "reply": { "endpoints": ["http://100.101.102.103:7465"], "relay": true } }
```

- `relays[0]` MUST equal `relay`; `relays` absent means `[relay]` (or none
  when `relay` is absent too). At most three entries, each an `https` URL with
  a host, no duplicates; otherwise the phone rejects the message (`400`).
- The desktop sends a `relay_update` with `relays` to every phone that lists the
  feature and holds a grant: right after pairing when it has backups, and
  whenever the list changes. It is pushed through the **previous** list with
  failover and retried as in §4.6.
- A phone without the feature gets a `relay_update` (without `relays`) only
  when the primary changes, exactly as in v1. It keeps using the primary alone.
- A phone that holds no grant (for example because no relay could notify it)
  can't be told; it keeps the list it has until it is paired again.
- A pending move or tombstone is given up only when **every** relay answered
  with a final error (§4.5, §4.6); if any relay failed transiently, it is
  retried.
- The pairing link (§5) still carries only the primary.

**Phone.**

- Stores the list for that desktop. A phone with the feature that receives a
  `relay_update` without `relays` treats it as a one-relay list.
- A `relay_update` can overtake the `pair_ack` that confirms a new pairing
  (pushes are not ordered). A valid `relay_update` from a desktop whose pairing
  is not yet confirmed is therefore kept (the newest one only) and applied once
  the pairing is confirmed; it is dropped if the pairing is declined or expires.
- Registers (§6.5) at every relay in the list that can notify this app (its
  `/v1/info` lists the app's topic). It gives the desktop a grant when at
  least one registration succeeded (or, before the app has a push token, when
  at least one relay can notify it; it registers once the token arrives), and sends it in the `phone_update` of
  step 2 of §4.6. Relays that cannot notify this app are still used for
  replies and stashes.
- Revokes the desktop's grants at relays that left the list, and unregisters
  there when no other desktop uses them (§6.5).
- Replies (§6.2) try `reply.endpoints`, then, if `reply.relay`, the relays in
  order. The fetch path (§6.3) tries `fetch.endpoints`, then, if
  `fetch.relay`, the stash at each relay in order.
- Between relays, two `4xx` answers are not final, because another relay may
  still succeed: `429` (that relay is throttling) and, on the fetch path, `404`
  (the notice doesn't say which relay holds the stash). Every other `4xx` stops
  as in §6.2. A `429` or `404` from the last relay is final.
- Unpairing revokes the grant at every relay of that desktop.
- Relay URLs come only from pairing or an authenticated `relay_update`, never
  from a push or notice.

**Compatibility.** A v1.1 phone ignores `relays` and uses the primary. A
v1.1 desktop never sends `relays`. Relays are unchanged, so any mix of relay
versions works.

## 7. Classifying data to sign

The phone parses `data` itself:

- **SSHSIG** (git/`ssh-keygen -Y sign`): `"SSHSIG"` (6 bytes) ‖ string namespace ‖
  string reserved ‖ string hash_algorithm ‖ string H(message). Show namespace
  (`git` → "Git commit/tag signature").
- **SSH user auth**: string session_id ‖ byte 50 ‖ string user ‖ string service
  ‖ string `"publickey"` or `"publickey-hostbound-v00@openssh.com"` ‖ bool TRUE
  ‖ string algorithm ‖ string public key blob ‖ (hostbound only) string server host key.
  Show `user`, and the host key fingerprint (from hostbound or `session_bind`),
  mapped to a known name when it matches a built-in table (github.com, gitlab.com, …),
  or to the user's own name for that key. The user's names stay on the phone, can't
  replace or repeat a built-in one, and never change what kind of request it is.
- **PAM request** (`pam_ssh_agent_auth`, or `pam_rssh` with
  `challenge=pam_ssh_agent_auth`; usually `sudo` on a server, through a forwarded
  agent): string request ‖ byte 54 ‖ string requesting user ‖ string
  `"pam_ssh_agent_auth"` ‖ string `"publickey"` ‖ bool TRUE ‖ string algorithm ‖ string
  public key blob, where request = uint32 101 ‖ string cookie (≥ 16 bytes) ‖ string user ‖
  string requesting user (the same as outside) ‖ string PAM service ‖ string working
  directory ‖ string command ‖ string host ‖ uint64 Unix time, and command = empty, or
  uint32 count (≥ 1) ‖ count × string. Users, service and host must be UTF-8. Show
  service, host, requesting user and command, with hidden characters escaped and the host
  before the command.
  - All of it is the server's own account of itself: `host` is its hostname, not proof of
    which server it is. The server checks the signature against its own copy, so an
    approval is good for that one request only.
  - `user` is `PAM_USER`. For `sudo` that is whose authentication is asked for, normally the
    caller. The data doesn't say who the command runs as, so don't claim it does.
  - `pam_ssh_agent_auth` silently keeps only 256 bytes of an argument and 255 arguments, and
    drops empty ones. Warn when an argument has exactly 256 bytes, when there are 255 or
    more, and when there is no command at all.
  - Never covered by a timed approval (§4.4.1).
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

### 8.2 Software keys (optional, extractable)

Generated on the phone or imported, for algorithms the Secure Enclave can't do
or for keys the user already has:

| Type | Public key blob | Signature blob |
|---|---|---|
| `ssh-ed25519` (RFC 8709) | string `"ssh-ed25519"` ‖ string pk (32) | string `"ssh-ed25519"` ‖ string sig (64), Ed25519 over `data` |
| `ecdsa-sha2-nistp256` | as §8 | as §8 (SHA-256) |
| `ecdsa-sha2-nistp384` (RFC 5656) | string alg ‖ string `"nistp384"` ‖ string Q (97) | string alg ‖ string(mpint r ‖ mpint s), over SHA-384(`data`) |
| `ecdsa-sha2-nistp521` (RFC 5656) | string alg ‖ string `"nistp521"` ‖ string Q (133) | string alg ‖ string(mpint r ‖ mpint s), over SHA-512(`data`) |

RSA is not supported.

**Storage on the phone.** The private key is encrypted (HPKE, `info =
"silo/v1 software key"`) to a per-key Secure Enclave key-agreement key whose
access control carries the key's `policy` (§4.4). The ciphertext lives in the
keychain with `ThisDeviceOnly` accessibility (excluded from backups and iCloud).
Every signature, and every export, decrypts it after the policy's
authentication; the plaintext exists in app memory only for that operation.

**Import / export** use the OpenSSH private key format
(`-----BEGIN OPENSSH PRIVATE KEY-----`, PROTOCOL.key): unencrypted, or with
`kdfname "bcrypt"` + cipher `aes256-ctr` (what `ssh-keygen` writes). The app
also imports PKCS#8 PEM for ECDSA. Export always requires the key's
authentication and offers a passphrase (strongly recommended; exporting without
one needs an extra confirmation). Exported files are interoperable with
`ssh-keygen`, `ssh-add` and Go's `x/crypto/ssh`.

**Warning (shown when creating, importing and exporting a software key):**
"Software keys are stored encrypted on this iPhone, **not inside the Secure
Enclave**. They can be exported, and malware on a compromised device (for
example a jailbroken iPhone) could extract them. Prefer Secure Enclave keys
when your servers accept them."
