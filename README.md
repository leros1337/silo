<p align="center">
  <img src="docs/logo.png" alt="Silo" width="96" height="96">
</p>

<h1 align="center">Silo</h1>

<p align="center">Your iPhone as a hardware SSH key.<br><sub>Desktop agent: <a href="https://github.com/leros1337/silo/releases/latest"><b>released</b></a> · iPhone app: <a href="https://testflight.apple.com/join/VhnyCNsA"><b>public beta on TestFlight</b></a></sub></p>

<p align="center">
  <a href="https://github.com/leros1337/silo/releases/latest"><img alt="agent release" src="https://img.shields.io/github/v/release/leros1337/silo?style=flat-square&label=agent&filter=agent%2Fv*"></a>
  <a href="https://testflight.apple.com/join/VhnyCNsA"><img alt="iPhone app on TestFlight" src="https://img.shields.io/badge/iPhone%20app-TestFlight%20beta-3F5FD8?style=flat-square&logo=apple&logoColor=white"></a>
  <a href="LICENSE"><img alt="MIT licence" src="https://img.shields.io/badge/license-MIT-3F5FD8?style=flat-square"></a>
  <a href="https://silo.neechan.pro"><img alt="website" src="https://img.shields.io/badge/web-silo.neechan.pro-3F5FD8?style=flat-square"></a>
</p>

SSH keys are generated inside the iPhone's **Secure Enclave** and never leave
it. Your Mac or PC runs `silo-agent`, which speaks the normal OpenSSH agent
protocol. Every signature (`git push`, `ssh host`, `git commit -S`) shows up on
the phone, which tells you what is being signed. You approve it with Face ID.

Inspired by [Secretive](https://github.com/maxgoedjen/secretive) (MIT); parts of
its SSH and Secure Enclave code are forked into `ios/SiloKit`.

## Get the iPhone app

The iPhone app is in public beta on TestFlight (iOS 18 or later). Install Apple's
free [TestFlight](https://apps.apple.com/app/testflight/id899247664) app, then open
the invitation: **[testflight.apple.com/join/VhnyCNsA](https://testflight.apple.com/join/VhnyCNsA)**.

## Install the agent

| | |
|---|---|
| **macOS, Linux** (Homebrew) | `brew install leros1337/tap/silo-agent` |
| **Windows** | zip for x64 or ARM from [Releases](https://github.com/leros1337/silo/releases/latest) (winget `leros1337.SiloAgent` is under review) |
| **Linux** (no Homebrew) | archive from [Releases](https://github.com/leros1337/silo/releases/latest); then `silo-agent update` keeps it current |

```sh
silo-agent init               # desktop identity and config (public relay by default)
silo-agent service install    # start at login
silo-agent pair               # scan the QR code with the Silo iPhone app
silo-agent ssh-config install # optional: IdentityAgent in ~/.ssh/config
```

Pairing needs the iPhone app from the [TestFlight beta](https://testflight.apple.com/join/VhnyCNsA). The
full guide (updates, removal, Windows details) is at
[silo.neechan.pro/en/install](https://silo.neechan.pro/en/install/), and every
command is described in [`agent/README.md`](agent/README.md).

Every release is signed and attested. Check a download with
`gh attestation verify <file> --repo leros1337/silo --signer-workflow leros1337/silo/.github/workflows/agent-release.yml`
and `gh release verify agent/v<version> --repo leros1337/silo`; `checksums.txt.sig`
is what `silo-agent update` verifies. How releases are built: [`agent/RELEASING.md`](agent/RELEASING.md).

### Built for AI coding agents

Coding agents such as **T3 Code**, **Orca**, **Paseo** and others run `git commit`,
`git push` and signed commits on your machine. With Silo as the SSH agent, each of
those signatures waits for **your approval on the iPhone**. An agent can prepare
the work, but it can't push to your remotes or sign a commit in your name until you
approve it with Face ID, from wherever you are. The phone shows what is being
signed (a push to `github.com` as `git`, or a git commit signature), so you approve
deliberately rather than blindly. Point the agent's environment at Silo
(`SSH_AUTH_SOCK`, or `silo-agent service install --set-env` on macOS for GUI apps)
and nothing else changes.

```
ssh / git ─► silo-agent ──(1) push, E2E encrypted──► relay ─► APNs ─► iPhone
                 ▲                                                      │ Face ID
                 └──(2) signature: Tailscale direct, or relay fallback ─┘
```

## Repository

| Dir | What | Stack |
|---|---|---|
| `proto/` | Wire protocol spec ([`PROTOCOL.md`](proto/PROTOCOL.md)) and cross-language test vectors | — |
| `proto/go/` | Shared Go module: envelopes, SSH encodings, relay API, conformance suite (`relaytest`) | Go 1.27.4 |
| `agent/` | Desktop agent + CLI (`silo-agent`) for macOS, Windows and Linux; fake phone and fake relay for development | Go 1.27.4 |
| `ios/` | iPhone app, Notification Service Extension, `SiloKit` package, Icon Composer app icon | Swift 6, iOS 18+ |
| `relay/` | Public relay at `https://silo-relay.neechan.pro` | Cloudflare Workers + Durable Objects, TypeScript |
| `relayd/` | Self-hostable relay (single static binary, Docker, systemd) | Go 1.27.4 |

Both relays pass the same black-box conformance suite (`proto/go/relaytest`).

## Keys

| Storage | Algorithms | Notes |
|---|---|---|
| **Secure Enclave** (default) | `ecdsa-sha2-nistp256`; `ssh-mldsa-87` (post-quantum, iOS 26+) | Can't be exported or extracted. ML-DSA-87 isn't accepted by stock OpenSSH, GitHub, GitLab or Bitbucket yet. |
| **Software** (advanced) | `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521` | Generate, import or export (OpenSSH format, optional passphrase). Encrypted under a Secure Enclave key, but **can be extracted from a compromised device**. Clearly marked everywhere. |

Each key has a policy for how its use is approved:

- **Face ID or passcode** (default): survives Face ID and Touch ID changes.
- **Face ID only, strict**: bound to the enrolled biometrics. Adding a fingerprint or appearance, or resetting Face ID, destroys the key. The app detects this and offers a replacement.
- **Tap to approve**: the device must be unlocked, and you tap Approve in the notification.

## Security model

- **Pairing** uses a QR code, Face ID or Touch ID on the phone, and a **6-digit code confirmed on both screens**, so a captured or phishing QR code can't silently pair a foreign device. Each side shows the other's fingerprint.
- **Messages** between phone and desktop are encrypted (HPKE) and signed (ECDSA) end to end, with replay protection. Relays only see ciphertext.
- **The phone classifies each request itself** (SSH login as `git` to github.com, a git signature, unknown data) and flags forwarded agents. Desktop-reported details are shown as advisory only, and the desktop label is the name stored at pairing.
- **Push is authorised by the phone.** The phone registers its own push token with the relay and gives each desktop a signed, revocable grant. Desktops never learn the push token.
- **Unpairing is mutual**: either side can unpair, and the other side forgets the pairing and drops anything else from it.
- **The desktop identity** is kept in the macOS Keychain or Windows DPAPI. Every signature that comes back is verified before it goes to ssh or git. Desktops also enforce rate limits, the per-sender relay limit, and cancel a request when its client disconnects.

Details and the threat analysis behind these choices are in [`proto/PROTOCOL.md`](proto/PROTOCOL.md).

## Relays

- **Public relay:** `https://silo-relay.neechan.pro` is the default for `silo-agent init`. It stores only phone push registrations (deleted after 180 days without use) and holds large encrypted requests for at most 120 s.
- **Self-hosted:** run `relayd` and point desktops at it with `silo-agent init --relay https://relay.example.com` (or, once paired, `silo-agent relay set https://relay.example.com`, which moves the phones too). The phone picks the relay up from the pairing QR code. Push modes:
  - `upstream`: use the official app. Your relay forwards only the wake-up push to the public relay.
  - `direct`: use your own app build and APNs key.
  - `none`: no notifications.

  Access can be `public` or `private` (an allowlist of desktops). See [`relayd/README.md`](relayd/README.md).

## Development

```bash
make help                # all targets
make test                # proto/go, agent, relayd, SiloKit and Worker tests
make scan                # gitleaks + trufflehog
make vuln                # govulncheck on every Go module (code paths + stdlib)
make audit               # scan + vuln
make conformance-worker  # relay conformance suite against the Worker (wrangler dev)
make ios-preview         # install a preview build on DEVICE="My iPhone" (no push)
make ios-device          # full build with push (needs an Apple ID in Xcode)
make agent-all           # cross-compile silo-agent
make relayd-docker       # build the relayd container image
```

You can work on the whole flow without an iPhone, using `silo-fakephone` and the in-process fake relay (see [`agent/README.md`](agent/README.md)). iOS signing settings live in `ios/Config/Local.xcconfig` (copy the `.example`).

## License

[MIT](LICENSE). Third-party code keeps its own license: Secretive (MIT) and Go `x/crypto`'s bcrypt_pbkdf
ported to Swift (BSD-3); see [`ios/THIRD_PARTY_NOTICES.md`](ios/THIRD_PARTY_NOTICES.md).
