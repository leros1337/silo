# silo-agent

The desktop half of Silo: an OpenSSH agent (macOS, Windows, Linux) whose keys
live in an iPhone Secure Enclave. Every sign request is end-to-end encrypted
and sent to the phone for approval. The wire protocol is `../proto/PROTOCOL.md`.

## Use

```sh
silo-agent init                    # relay defaults to https://silo-relay.neechan.pro (--relay URL|off)
silo-agent service install [--set-env]                           # start at login (or run `silo-agent run` yourself)
silo-agent pair                                                  # scan the QR, then confirm the code on both screens
silo-agent keys --email you@example.com                          # public keys + git / SSH_AUTH_SOCK setup
silo-agent status
```

Config lives in `~/Library/Application Support/silo` (macOS), `%AppData%\silo`
(Windows) or `$XDG_CONFIG_HOME/silo` (Linux). `--home DIR` or `$SILO_HOME`
overrides it. The inbox listens on the Tailscale addresses by default (port
7465). Set `listen_addr` / `endpoints` in `config.json` to change that.

### Relay

The relay (PROTOCOL.md §6.2–§6.7) wakes the phone and carries replies when
Tailscale can't. It is the public instance by default, or self-hosted
(`relayd/`) with `init --relay https://relay.example.com`. `init` and
`status` show what `GET /v1/info` reports:

- **mode**: `public` relays need no setup. A `private` relay only serves
  allowlisted desktops: `init` then prints this desktop's id for the operator
  (Worker `DESKTOPS` secret / relayd `allowed_desktops`).
- **push**: `direct` (the relay sends APNs), `upstream` (it forwards to
  another relay; the agent then sends only fetch notices, never the envelope),
  or `none` (no notifications: the agent warns that phones won't be woken).

The desktop never sees the phone's APNs token. The phone registers it with the
relay and hands the desktop a signed **push grant** at pairing (and in
`phone_update`). A phone paired without a grant (it couldn't reach a relay)
gets no notifications: sign requests fail at once with "phone has not
authorised push through the relay; open Silo on the phone". If the phone
revokes the desktop, pushes fail with "push grant rejected (re-pair or open
Silo on the phone)". Records written by older agents are migrated on load:
the stored APNs token is dropped.

Only one agent runs per socket or pipe. A second `run` exits with
"silo-agent already running" and never removes a live socket.

### Pairing

`silo-agent pair` prints this desktop's **fingerprint** (e.g. `6020-0D67-F930-6555`)
above the QR code. The phone shows it too, so you can check you are pairing
the right computer. After the phone scans the code, the agent asks:

```
Phone "Lain's iPhone" (fingerprint 9B18-5973-2A8B-DA0E) wants to pair. Code: 823 662. Does your phone show the same code? [y/N]
```

Only `y` / `yes` pairs. Anything else, no answer within 120 s, or Ctrl-D
declines. A declined or timed-out pairing stores nothing, and the one-time
code is spent either way. This stops a captured or photographed QR code from
silently pairing someone else's phone: the prompt shows *their* phone's name
and fingerprint, and their code won't match yours. The phone learns the
result from its held request (`200` / `403` / `408`), or, when it paired via
the relay, from a `pair_ack` push. `--yes` skips the question for scripted
setups (with a warning). Without a terminal and without `--yes`, `pair`
refuses. `status` and `keys` show each phone's fingerprint, and `status` also
shows the desktop's own.

### Which key is used?

When the phone has several keys and only some are authorised on a server:

1. The agent lists the keys in the **phone's key order**, which stays stable
   across restarts and `phone_update`. `ssh-add -l` shows it.
2. OpenSSH, git and Go's `x/crypto/ssh` first send a signature-less
   *query* for each key in that order (RFC 4252 §7, `SSH_MSG_USERAUTH_PK_OK`).
   Only a key the server answers "OK" to is passed to the agent for signing.
   Rejected keys never reach the phone, so you get exactly one approval
   request, for the first key the server accepts.
3. **Caveat, `MaxAuthTries`:** sshd counts every rejected key offer (default
   6). If several unauthorised keys come before the right one, the server
   disconnects ("Too many authentication failures") before trying it, and
   nothing reaches the phone.

To make a host use one specific key, pin it with its public key file. The
private key stays on the phone; ssh matches the `.pub` against the agent:

```sh
silo-agent keys --write-pub ~/.ssh/silo     # writes <key name>.pub per key (0644, safe file names)
```

```
# ~/.ssh/config
Host github.com
    IdentitiesOnly yes
    IdentityFile ~/.ssh/silo/GitHub.pub
```

With `IdentitiesOnly yes`, only that key is offered and signed. This behaviour
is pinned by end-to-end tests against an in-process SSH server using both the
x/crypto client and the real `ssh` binary.

### Unpairing

Unpairing is mutual (PROTOCOL.md §4.5).
- **`silo-agent unpair <phone>`** forgets the phone at once. If it holds a
  push grant, it also pushes a `pair_revoke` to the phone through the relay.
  If that can't be delivered now, a tombstone stays in `tombstones.json`
  (listed by `status`). The daemon retries at startup and on every relay
  reconnect, re-sealing each attempt, until the relay accepts it, reports the
  phone or grant gone (404/403/410), or 7 days pass. Without a grant, the
  phone is told nothing; it drops the pairing when it next tries to reach
  this desktop. In-flight sign requests for that phone fail within
  a second (the daemon notices it vanish from `phones.json`).
- **When the phone unpairs**, its `pair_revoke` removes it here immediately:
  its keys leave `ssh-add -l`, its pending sign requests fail, and its grant
  is deleted.

Either way, envelopes from a removed peer are rejected like any unknown
sender's.

### Identity storage

The desktop identity (its HPKE and signing private keys) is kept in an OS store,
chosen by `identity_store` in `config.json` (or `init --identity-store`):

| value | where |
|---|---|
| `auto` (default) | `keychain` on macOS, `dpapi` on Windows, `file` elsewhere |
| `keychain` | macOS login Keychain: generic password, service `com.leros1337.silo.agent`, account `identity` (`identity:<8 hex>` for a non-default `--home`), not synced, this device only |
| `dpapi` | `identity.dpapi`, encrypted with Windows DPAPI for the current user |
| `file` | `identity.json`, mode 0600 (plaintext) |

An existing plaintext `identity.json` is migrated automatically on the next
`init`, `run` or `status`. The identity is written to the store and read back,
and only then is the file zeroed and deleted. If any step fails the file stays
and the command fails. The agent never creates a replacement identity when the
store can't be read, because a new identity would unpair every phone.

**macOS Keychain prompt:** the item lives in the login keychain, and its access
list is tied to the code signature of the binary that created it. A locally
rebuilt (ad-hoc signed) `silo-agent` is a "different app" to the Keychain, so
the first access after a rebuild shows an "allow access" prompt. Click
**Always Allow** once. Developer ID-signed release builds keep a stable
signature and do not prompt. macOS binaries must be built with cgo
(`make darwin`). A `CGO_ENABLED=0` build cannot reach the Keychain: it warns,
uses `identity.json`, and refuses to create a new identity unless
`identity_store` is `file`.

### Start at login

`silo-agent service install|uninstall|status|restart`. Run it from the
installed binary, not `go run`.

- **macOS:** LaunchAgent `~/Library/LaunchAgents/com.leros1337.silo.agent.plist`
  (restarted on crash). Logs go to `~/Library/Logs/silo/agent.log`.
  `--set-env` makes the agent run `launchctl setenv SSH_AUTH_SOCK …` while it
  runs, so GUI apps (VS Code, Tower, …) started afterwards use Silo.
- **Windows:** no admin rights needed. It writes the HKCU `…\CurrentVersion\Run`
  value `SiloAgent` pointing at `silo-agentw.exe` (a console-less build) next to
  `silo-agent.exe`, and starts the agent now. Logs go to
  `%LOCALAPPDATA%\silo\agent.log`. `--set-env` sets the user `SSH_AUTH_SOCK` to
  the pipe. Build both binaries with `make windows`; without
  `silo-agentw.exe` the console binary is used and a window stays open.
- **Linux:** systemd user unit `~/.config/systemd/user/silo-agent.service`
  (`Restart=on-failure`); logs via `journalctl --user -u silo-agent`.

`run --log-file PATH` writes logs to a 0600 file, rotated at 5 MiB with one
`.1` backup.

### Post-quantum keys (`ssh-mldsa-87`)

Phones on iOS 26+ can hold optional ML-DSA-87 keys (PROTOCOL.md §8.1). The
agent lists them with format `ssh-mldsa-87`, forwards sign requests as usual,
and verifies the returned signature (pure ML-DSA-87, empty context) before
handing it to the client. `silo-agent keys` prints them with a warning.
**Stock OpenSSH (10.x) and GitHub/GitLab/Bitbucket do not accept this key
type** (OpenSSH only ships its own hybrid `ssh-mldsa44-ed25519@openssh.com`),
and this Mac's `ssh-keygen` 10.5 cannot even parse the public key. Such keys
only work with SSH stacks that implement draft-sfluhrer-ssh-mldsa. Keep a
P-256 key for everyday use; git setup hints always pick a P-256 key.

A request for an ML-DSA key is too large for an APNs push (4 KB), so the agent
uses the **fetch path** (§6.3) whenever the push payload would exceed 3800
bytes, or when the relay answers 413. The sealed request is served at
`GET /v1/outbox/{id}` on the inbox while it is pending (same rate limits) and
stashed in the relay for 120 s. The push then carries only
`{from, to, id, endpoints, relay}`, and the phone fetches the envelope from the
endpoints first, then the relay stash. P-256 requests still go inline.

### Software keys

The phone can also hold software keys (PROTOCOL.md §8.2), generated or
imported: `ssh-ed25519` and `ecdsa-sha2-nistp256/384/521`. They are encrypted
on the phone but live outside the Secure Enclave and can be exported. The agent
signs with them exactly like other keys, verifies the returned signatures, and
labels them everywhere:
- `ssh-add -l` shows `<name> (silo: <phone>, software key)`.
- `silo-agent keys`, `status` and `pair` show "software key, not
  hardware-protected".

Stock OpenSSH and GitHub accept these types (unlike `ssh-mldsa-87`). The git
setup hints still prefer a Secure Enclave key. Vectors (throwaway keys,
including OpenSSH files made by `ssh-keygen`) are in
`proto/vectors/software_keys.json`.

### Network behaviour and limits

- **Tailscale changes:** with `listen_addr` unset, the agent re-checks its
  Tailscale addresses every 30 s, and also soon after a failed push or a relay
  reconnect. It binds inbox listeners for new addresses and closes those for
  vanished ones; in-flight requests get 2 s to finish. Starting before
  Tailscale is fine. A bind failure is logged and retried. Each sign request
  advertises only the endpoints live at that moment. With none, the phone
  answers through the relay. With no relay either, the sign request fails at
  once ("no reply path") instead of notifying a phone that could not answer.
  An explicit `listen_addr` still fails fast at startup. `status` shows the
  running daemon's live endpoints (from `agent-state.json`).
- **SSH client hangs up mid-request:** the request is cancelled at once and
  its pending entry dropped. A late answer from the phone gets 404. The phone
  is not told yet (a future `sign_cancel` message).
- **Inbox abuse limits:** per remote IP 10 requests/s (burst 20), checked
  before the body is read or any crypto runs. 10 rejected envelopes
  (400/401/409/410) within a minute lock that IP out for 5 minutes. At most 32
  requests are in flight. All of these answer **503 with `Retry-After`**, never
  429, because a 4xx is final for the phone while a 5xx makes it fall back to
  the relay. Server timeouts: header 5 s, read 10 s, write 10 s, idle 60 s;
  headers ≤ 8 KiB.
- **Relay WebSocket:** limited per sender. Envelopes from a paired phone with
  a valid signature use that phone's bucket (20/s, burst 40). Everything else
  (unknown senders, bad signatures, `pair_confirm`) shares one small bucket
  (5/s, burst 10), so junk aimed at this desktop can't crowd out your phones'
  replies. Drops are logged at most every 10 s, with counts per class.
- **Local sign requests:** at most `max_pending_requests` (default 8) can wait
  for the phone at once, and each key allows `sign_requests_per_minute`
  (default 30, burst 10). Requests over either limit fail immediately
  (logged), so a runaway local process cannot flood the phone with
  notifications.

## Develop without an iPhone

`silo-fakephone` is a software phone. Its `relay` command also runs a local
fake relay with the real API (device signatures, phone registration, push
grants and revocation, info, stash, WebSocket and `/v1/relay/{id}`
forwarding), so the whole register → grant → push → approve → reply path runs
on loopback:

```sh
cd agent
export SILO_HOME=/tmp/silo-dev/home SILO_FAKEPHONE_STATE=/tmp/silo-dev/phone.json

# 1. desktop config pointing at the fake relay, inbox on loopback
go run ./cmd/silo-agent init --identity-store file --relay http://127.0.0.1:8787 --listen 127.0.0.1 --socket /tmp/silo-dev/agent.sock

# 2. terminal A: fake relay + phone; it prompts y/n for each request (--mode auto|deny|error|ignore).
#    --relay-mode private --allow <desktop id> and --push upstream|none emulate other relay setups.
go run ./cmd/silo-fakephone relay --mode ask

# 3. terminal B: the daemon
go run ./cmd/silo-agent run --log-level debug

# 4. terminal C: pair, then hand the printed silo:// URL to the fake phone
#    (it registers its push token at the relay from the QR and sends a grant; --no-grant to skip)
go run ./cmd/silo-agent pair --no-qr          # answer y once the fake phone prints the same code
go run ./cmd/silo-fakephone pair 'silo://pair?p=...'

# 5. use it
export SSH_AUTH_SOCK=/tmp/silo-dev/agent.sock
ssh-add -L > /tmp/silo-dev/key.pub
echo hi > /tmp/silo-dev/msg && ssh-keygen -Y sign -n git -f /tmp/silo-dev/key.pub /tmp/silo-dev/msg
```

Other fake-phone commands: `show` (id, keys, paired desktops),
`unpair <desktop>` (revokes the grant at the relay and forgets the desktop),
`update --add-key NAME [--type mldsa]` (re-registers, sends `phone_update` with a fresh grant; `--type mldsa` adds an `ssh-mldsa-87` key, whose requests take the fetch path), and `respond` (answers envelopes
read from stdin as a bare envelope, a `/v1/push` body or an APNs payload).
The fake phone answers like the app does: each `reply.endpoints` entry first,
then `POST /v1/relay/{id}` when `reply.relay` is true. To test the
relay-WebSocket return path, leave out `--listen` on a machine without
Tailscale; the agent then runs relay-only.

The state file holds private keys in plain JSON, so use it for development only.

## Tests

```sh
make test               # go test -race ./...: includes in-process e2e tests and, if present, ssh-keygen -Y sign/verify
make lint               # go vet + staticcheck
make all                # dist/{darwin,windows,linux}-{arm64,amd64}; Windows gets silo-agent.exe + silo-agentw.exe
SILO_KEYCHAIN_TEST=1 go test ./internal/secretstore -run Keychain -v   # real login Keychain, opt-in, cleans up
```

`internal/proto` also checks `../proto/vectors/envelope_swift.json` (sealed by
the iOS code) when that file exists.

The tests never touch the real Keychain unless `SILO_KEYCHAIN_TEST=1` is set.
They use the file or in-memory identity store. The dev loop above uses
`--identity-store file`. Without it, `auto` puts a dev identity (account
`identity:<hash of $SILO_HOME>`) in your login Keychain.
