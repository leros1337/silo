<p align="center">
  <img src="docs/logo.png" alt="Silo" width="96" height="96">
</p>

<h1 align="center">Silo</h1>

<p align="center">Your iPhone as a hardware SSH key.<br><sub>Desktop agent: <a href="https://github.com/leros1337/silo/releases/latest"><b>released</b></a> · iPhone app: <a href="https://apps.apple.com/app/id6843514401"><b>on the App Store</b></a></sub></p>

<p align="center">
  <a href="https://github.com/leros1337/silo/releases/latest"><img alt="agent release" src="https://img.shields.io/github/v/release/leros1337/silo?style=flat-square&label=agent&filter=agent%2Fv*"></a>
  <a href="https://apps.apple.com/app/id6843514401"><img alt="iPhone app on the App Store" src="https://img.shields.io/badge/iPhone%20app-App%20Store-3F5FD8?style=flat-square&logo=apple&logoColor=white"></a>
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

Silo is free on the App Store, for iPhone with iOS 18 or later:
**[Silo: SSH Key Agent](https://apps.apple.com/app/id6843514401)**.

## Install the agent

| | |
|---|---|
| **macOS, Linux** (Homebrew) | `brew install leros1337/tap/silo-agent` |
| **Windows** | zip for x64 or ARM from [Releases](https://github.com/leros1337/silo/releases/latest) (winget `leros1337.SiloAgent` is under review) |
| **macOS, Linux** (no Homebrew) | archive from [Releases](https://github.com/leros1337/silo/releases/latest) |

`silo-agent update` keeps any of these current: it installs a signed release
in place, or runs `brew upgrade` / `winget upgrade` for those installs, and
restarts the agent.

```sh
silo-agent init               # desktop identity and config (public relay by default)
silo-agent service install    # start at login
silo-agent pair               # scan the QR code with the Silo iPhone app
silo-agent ssh-config install # optional: IdentityAgent in ~/.ssh/config
```

Pairing needs the iPhone app from the [App Store](https://apps.apple.com/app/id6843514401). The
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

## Use it

### Approve SSH logins and git

1. Put the phone's public key where you log in. `silo-agent keys` prints it. Add it to
   `~/.ssh/authorized_keys` on servers, or as an SSH key on GitHub or GitLab (add it again
   as a *signing* key for verified commits).
2. Point ssh at the agent: `silo-agent ssh-config install` adds `IdentityAgent` to
   `~/.ssh/config`, or set `SSH_AUTH_SOCK` to the socket that `silo-agent keys` shows.
3. Use ssh and git as usual:

   ```sh
   ssh deploy@web1          # the phone asks: SSH login as deploy to web1
   git pull                 # SSH login as git to github.com
   git commit -S -m "..."   # git commit signature
   ```

   Approve with Face ID and the command carries on. Deny it, and ssh fails with
   `Permission denied (publickey)`.

### Approve a specific command: actions

A normal approval says *who* logs in *where*, not what runs after that. An **action**
is a command saved on the desktop, either an SSH command or `git pull|fetch|push` in
one repository. When it runs, the phone shows **the exact command** before you approve:

```sh
silo-agent action add app-pull --git ~/src/app -- git pull --ff-only
silo-agent action add web-restart --ssh deploy@web1 -- sudo systemctl restart web

silo-agent action run app-pull           # the phone shows "git pull --ff-only" in ~/src/app
silo-agent action run app-pull --json    # for scripts and AI agents: {"exit":0,"output":"<base64>","logins":1}
silo-agent action list                   # also: show NAME, remove NAME
```

The agent runs the command itself:
- **One key only:** it gets a one-shot agent socket that offers only the action's key.
- **Pinned server:** your `~/.ssh/config` is not used, and the server's host key is pinned.
- **Limits:** each run has a login limit and a timeout.

This makes actions a good fit for AI coding agents. Allow them `silo-agent action run`
and they can pull or deploy only what you defined, and only after you have seen the
command on the phone.

`silo-agent action show NAME` also prints an `authorized_keys` line that pins the command
on the server, so that key can run only that command. Actions need the current iPhone
app; older versions show a plain login. Details:
[`agent/README.md`](agent/README.md#actions-commands-approved-on-the-phone).

## Repository

| Dir | What | Stack |
|---|---|---|
| `proto/` | Wire protocol spec ([`PROTOCOL.md`](proto/PROTOCOL.md)) and cross-language test vectors | — |
| `proto/go/` | Shared Go module: envelopes, SSH encodings, relay API, conformance suite (`relaytest`) | Go 1.27.5 |
| `agent/` | Desktop agent + CLI (`silo-agent`) for macOS, Windows and Linux; fake phone and fake relay for development | Go 1.27.5 |
| `ios/` | iPhone app, Notification Service Extension, `SiloKit` package, Icon Composer app icon | Swift 6, iOS 18+ |
| `relay/` | Public relay at `https://silo-relay.neechan.pro` | Cloudflare Workers + Durable Objects, TypeScript |
| `relayd/` | Self-hostable relay (single static binary, Docker, systemd) | Go 1.27.5 |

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
- **Face ID, then timed**: after Face ID or the passcode you can approve matching requests (Git signing, or logins to one server) from one computer for a while: 1, 5, 15 or 60 minutes, or up to 4 hours if you add it in Settings (which also has the default, "Once" at first). Silo then signs them in the background and shows a silent notification for each. **Less secure**: only the app asks for Face ID, not the Secure Enclave, and any program on that computer can use the key while the approval lasts. Needs a new key, Silo 1.2 or later and `silo-agent` 0.6.0 or later.

## Security model

- **Pairing** uses a QR code, Face ID or Touch ID on the phone, and a **6-digit code confirmed on both screens**, so a captured or phishing QR code can't silently pair a foreign device. Each side shows the other's fingerprint.
- **Messages** between phone and desktop are encrypted (HPKE) and signed (ECDSA) end to end, with replay protection. Relays only see ciphertext.
- **The phone classifies each request itself** (SSH login as `git` to github.com, a git signature, `sudo` on a server through `pam_ssh_agent_auth`, unknown data) and flags forwarded agents. You can give your own servers names, which stay on the phone. Desktop-reported details are shown as advisory only, and the desktop label is the name stored at pairing.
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
- **Backup relays:** a desktop can use up to three relays, a primary and two backups (`silo-agent relay add https://backup.example.net`, `relay remove URL`, or `relay set URL URL…` to replace the list). It stays connected to all of them and falls back to the next one when a relay is down, throttled or doesn't know the phone yet. The phone learns the list from the desktop, end to end encrypted, without re-pairing, registers at each relay, and sends its replies through the next relay when one fails. Older iPhone apps keep using the primary only.
- **Any mix per phone:** different desktops can use different relays. One can stay on the public relay while another uses your own `relayd`. The phone registers for notifications at every relay its desktops use, and Settings › Relays lists them with the desktops on each.
- **Connection status:** the cloud at the top left of the app turns green when every desktop has at least one relay that answers; tap it to check again and retry the relay. The Desktops tab shows each desktop's status: whether this iPhone reaches it directly (through the Tailscale app, or a router that routes Tailscale addresses), whether it is connected to each of its relays (relays from v1.1 on), and when it last sent a request.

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
