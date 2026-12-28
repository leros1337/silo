# silo-agent

The desktop half of Silo: an OpenSSH agent (macOS, Windows, Linux) whose keys
live in an iPhone Secure Enclave. Every sign request is end-to-end encrypted
and sent to the phone for approval. The wire protocol is `../proto/PROTOCOL.md`.

## Install

| | install | update | uninstall |
|---|---|---|---|
| macOS, Linux (Homebrew) | `brew install leros1337/tap/silo-agent` | `silo-agent update` (runs `brew upgrade leros1337/tap/silo-agent`, then restarts the agent) | `silo-agent ssh-config uninstall`, `silo-agent service uninstall`, then `brew uninstall silo-agent` |
| Windows | zip from [Releases](https://github.com/leros1337/silo/releases/latest), extracted to a folder that stays put, then `.\silo-agent.exe path install` (soon: `winget install leros1337.SiloAgent`, under review) | `silo-agent update` (zip: replaces both `.exe` files; winget: runs `winget upgrade`) | `silo-agent ssh-config uninstall`, `silo-agent service uninstall`, then `winget uninstall leros1337.SiloAgent` (zip: `silo-agent path uninstall`, delete the folder) |
| macOS, Linux (tarball) | extract `silo-agent` (and, on macOS, `SiloAgent.app` next to it) from the release into `~/.local/bin`, or anywhere and `./silo-agent path install` | `silo-agent update` | `silo-agent ssh-config uninstall`, `silo-agent service uninstall`, `silo-agent path uninstall`, delete the binary (and `SiloAgent.app`) |

Run `service uninstall` before removing the package: neither Homebrew
formulae nor winget portable packages can run cleanup, so the LaunchAgent,
systemd unit or Run value would stay behind pointing at a missing file.
Uninstalling keeps the config directory (identity, paired phones); delete it
to forget the pairing.

### `silo-agent path`

`silo-agent path install|uninstall|status [--dir DIR]` puts the binary on
PATH without admin rights, so `silo-agent` works in any new terminal:

- **Windows:** adds the binary's folder (or `--dir`) to the user `Path`
  (HKCU\Environment, kept as `REG_EXPAND_SZ`) and tells Explorer, so new
  terminals see it. An entry spelled differently (case, quotes, trailing `\`,
  `%LOCALAPPDATA%\…`) counts as the same folder; `uninstall` removes every
  copy and nothing else.
- **Linux (and macOS):** links `~/.local/bin/silo-agent` (or `--dir`) to the
  binary, and says so when that directory is not on PATH. It replaces only an
  older link to a silo-agent binary, never a file or another program's link,
  and `uninstall` removes only such a link. `silo-agent update` replaces the
  binary in place, so the link keeps working.

Binaries installed by Homebrew, Nix or winget are already on PATH; `path
install` says so and changes nothing.

### `silo-agent update`

```sh
silo-agent update --check      # installed vs latest release; changes nothing
silo-agent update              # asks, updates, restarts the login service
silo-agent update --yes --version 1.2.3 [--force]   # pin a version; --force allows a downgrade
silo-agent update --yes --no-restart                # leave the running agent alone
```

It picks the newest `agent/v*` GitHub release (prereleases only with
`--pre`), compares it with the installed version, asks (`--yes` skips the
question; without a terminal it refuses unless `--yes` is given), and then
updates according to how silo-agent was installed:

- **Release archive (macOS, Linux):** downloads `checksums.txt`,
  `checksums.txt.sig` and the archive for this architecture, and refuses to
  continue unless the signature verifies against an ed25519 key compiled into
  the running binary and the archive matches its checksum. The new binary is
  written next to the old one, must answer `version` with the expected
  version, and then atomically replaces it. It needs write access to the
  binary's directory (`sudo silo-agent update` for `/usr/local/bin`; then run
  `silo-agent restart` as your user). On macOS a Developer ID signed release
  keeps its Keychain access; an ad-hoc signed one is asked again, as after a
  `brew upgrade`. On macOS the notification helper `SiloAgent.app` next to
  the binary is replaced too (or added, coming from a release without it):
  the new bundle is written beside the old one and swapped in with a rename.
- **Release zip (Windows):** the same download and checks, then both
  `silo-agent.exe` and `silo-agentw.exe` are replaced. A running `.exe` can be
  renamed but not overwritten, so each old file becomes `<name>.old` and the
  new one takes its place; if the second swap fails the first is rolled back.
  The `.old` files are deleted at the next `update` or agent start, once
  nothing runs them.
- **Homebrew (macOS, Linux):** runs `brew upgrade leros1337/tap/silo-agent`
  (`brew` from PATH, else `/opt/homebrew/bin` or `/usr/local/bin`), showing
  its output. Homebrew carries stable releases only: `--pre` and `--version`
  are refused.
- **winget (Windows):** runs `winget upgrade --id leros1337.SiloAgent --exact`
  (with `--yes`: also `--accept-source-agreements --accept-package-agreements
  --disable-interactivity`; with `--version`: `--version X`). winget cannot
  delete a running `.exe`, so both binaries are first moved to
  `%LOCALAPPDATA%\silo\old` and put back if winget fails or installs nothing.
  winget cannot downgrade.
- **Nix:** refused; update through your Nix configuration.

Afterwards the agent's login service from `service install` (LaunchAgent,
Windows Run entry or systemd user unit) is restarted, unless `--no-restart`;
without one, restart `silo-agent start` yourself. Development builds are only
replaced with `--force`. Release provenance can also be checked by hand: see
`RELEASING.md`.

## Use

```sh
silo-agent init                    # relay defaults to https://silo-relay.neechan.pro (--relay URL|off)
silo-agent service install [--set-env]                           # start at login (or keep `silo-agent start` running)
silo-agent pair                                                  # scan the QR, then confirm the code on both screens
silo-agent ssh-config install [--host github.com]                # optional: IdentityAgent in ~/.ssh/config
silo-agent ssh-config install --host github.com --when-away      # or: the phone only while you are away (1Password etc. otherwise)
silo-agent away -v                                               # are you away? (exit 0 = yes)
silo-agent sign                                                  # commit signing on the phone while you are away: git setup
silo-agent keys --email you@example.com                          # public keys + git / SSH_AUTH_SOCK setup
silo-agent status
silo-agent restart                                               # restart the login service (after an update or a config change)
silo-agent relay set https://relay.example.com|off               # move desktop + phones to another relay (no re-pairing)
silo-agent relay add https://backup.example.net                  # add a backup relay (up to 2); relay remove URL drops one
silo-agent action add NAME --git DIR -- git pull                 # a command the phone shows before you approve (see Actions)
silo-agent action run NAME [--json]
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

#### Changing relays

```sh
silo-agent relay set https://relay.example.com   # or: silo-agent relay set off
```

`relay set` moves this desktop **and its phones** without re-pairing
(PROTOCOL.md §4.6). It checks the new relay's `/v1/info` (refuses an
unreachable one unless `--force`), saves it, and pushes a `relay_update` to
every phone with a push grant **through the old relay**, then restarts the
agent service (`--no-restart` to skip). Each phone, the next time Silo runs,
registers at the new relay, sends a fresh grant in a `phone_update`, and
unregisters from the old relay once no other desktop uses it.

- `status` lists phones still moving: "told; waiting for it to confirm"
  (open Silo on the phone) or "not told yet" (the old relay didn't take the
  push; the agent retries at startup, on reconnect and every 15 minutes, for
  7 days, re-sealing each attempt). A phone that sends a `phone_update` with
  its old grant (e.g. after adding a key) does not count as moved.
- Phones without a grant, or that the old relay reports as gone
  (404/403/410), can't be told: `relay set` says so, and they must be paired
  again.
- `relay set off`: the phones are told and leave the old relay; without a
  relay, requests reach a phone over Tailscale only while Silo is open on it.
- `init --relay` still changes only this desktop; with paired phones it
  warns and names them, because they can't be woken through the new relay.
- On the phone, Settings › Relays lists every relay it is registered at and
  which desktops use it. Silo unregisters from relays no desktop uses on its
  own; "Forget" does it by hand (and unpairs the desktops still on it).

#### Backup relays

```sh
silo-agent relay add https://backup.example.net             # append a backup
silo-agent relay set https://a.example https://b.example    # replace the list; the first is the primary
silo-agent relay remove https://a.example                   # the next relay becomes the primary
```

A desktop can use up to three relays (PROTOCOL.md §6.8): a **primary** (the
one in the pairing QR code, `relay_url` in `config.json`) and up to two
**backups** (`backup_relays`), kept in order. The relays need no changes,
and any mix of relay versions works.

- The agent keeps a WebSocket open to **every** relay, each reconnecting on
  its own, so a reply that arrives through any of them is delivered at once.
  `status` shows each relay with its role, `/v1/info` and, while the agent
  runs, whether its WebSocket is connected.
- **Failover:** every push to a phone (sign requests, `pair_ack`,
  `pair_revoke`, `relay_update`) goes to the relays in order. A connection
  error, timeout, `5xx`, `429`, `401` (a private relay that doesn't list this
  desktop), `403`, `404` or `410` moves on to the next relay; any other `4xx`
  does not (`413` switches to the fetch path at the same relay). When every relay fails, the error is the first relay's. For large
  requests the envelope is stashed at the relay about to be pushed through,
  so after a failover the next relay gets its own stash.
- **Phones learn the list without re-pairing.** A phone whose Silo app
  supports backups gets a `relay_update` with the whole list right after
  pairing, whenever the list changes, and as soon as an existing pairing's
  `phone_update` announces the feature (after an app update, or at the
  latest 3 days after an agent update; *Sync keys* in the app does it now). It then
  registers at every relay. Phones with an older app keep using the primary
  only and are told only when the primary changes (`relay set` says so).
  Updates go through the **previous** list, with the same retries as above.
- `relay add` / `relay set` check each new relay's `/v1/info` (`--force` to
  skip). `init --relay URL` sets the primary and keeps the backups;
  `init --relay off` drops them too. With backups every relay must be
  `https` (phones reject the whole list otherwise); a single `http://` relay
  still works for local development. Hosts must be ASCII (write an
  internationalised name in its `xn--` form), and URLs are compared after
  normalisation (case, default port, trailing slash). Two names for the same
  relay can't be detected: don't list a relay twice, or its WebSockets keep
  replacing each other.
- Backups in a hand-edited `config.json` that break these rules are ignored
  with a warning (`status`, every command, the agent log) instead of stopping
  the agent; fix them with `relay set`.
- Unpairing while a relay is down: the `pair_revoke` is retried through the
  relay list in force when the phone was unpaired. A pending `pair_revoke` or
  `relay_update` is given up only when **every** relay answered that the phone
  or grant is gone (404/403/410); a relay that failed transiently keeps it
  retrying.

Only one agent runs per socket or pipe. A second `run` exits with
"silo-agent already running" and never removes a live socket.

### ssh config

`silo-agent ssh-config install` points OpenSSH at the agent through
`~/.ssh/config` instead of `SSH_AUTH_SOCK`, so it also works in shells and
apps that never see your profile. It writes one marked block at the **top**
of the file (ssh keeps the first value it finds for each option):

```
# >>> silo-agent >>> (managed by `silo-agent ssh-config`; edits inside are replaced)
Host *
    IdentityAgent "/Users/you/.silo/agent.sock"
# <<< silo-agent <<<
```

- `--host PATTERN` (repeatable) limits it, e.g. `--host github.com --host '*.corp'`;
  the block then ends with `Host *` so your own global lines below keep applying
  to every host. Running `install` again replaces the block.
- Everything outside the markers is left as it was. The previous file is kept
  as `config.silo-backup`, the file mode is kept, a symlinked config (dotfile
  managers) is edited in place, and a missing `~/.ssh` / `config` is created
  0700 / 0600. A start marker without its end marker is refused, not "fixed".
- `install` and `status` list other `IdentityAgent` lines (1Password,
  Secretive, …) that the block now overrides; `status` also flags a block
  whose socket path no longer matches `config.json`.
- `uninstall` removes only the block.
- Windows writes the pipe as `//./pipe/silo-ssh-agent` (no backslash
  escaping). Git for Windows ships its own ssh, which ignores that config and
  cannot use named pipes: set `core.sshCommand` to
  `C:/Windows/System32/OpenSSH/ssh.exe`. Actions (`action add`) pick that
  ssh themselves when it is installed, whatever comes first on PATH.
- **Commit signing** (`git commit -S`, `ssh-keygen -Y sign`) does not read
  ssh config; it still needs `SSH_AUTH_SOCK` (see `silo-agent keys`), or
  silo-agent as git's signer (see "Commit signing while away" below).

### Only while you are away

With another agent for everyday use (1Password, Secretive, the system
agent), the phone can take over only when nobody is at the keyboard: an
approval dialog on the desktop then just times out (1Password gives up after
about a minute), and anything run by a script, cron job or coding agent fails.

```sh
silo-agent ssh-config install --host github.com --when-away [--idle 60s]
```

writes a conditional block instead of the plain one:

```
# >>> silo-agent >>> (managed by `silo-agent ssh-config`; edits inside are replaced)
Match host github.com exec "/opt/homebrew/opt/silo-agent/bin/silo-agent away"
    IdentityAgent "/Users/you/.silo/agent.sock"
Host *
# <<< silo-agent <<<
```

For each connection to those hosts ssh runs `silo-agent away` (a few
milliseconds), which exits 0 only when silo-agent is running **and** there
has been no keyboard or mouse input for `away_idle` (config.json, default
`60s`; `--idle` sets it). Otherwise the block does not match and your own
`IdentityAgent` / `SSH_AUTH_SOCK` answers as before. `silo-agent away -v`
says what it decided and why; `ssh-config status` shows the current answer.

How the idle time is read:

| OS | Source |
|---|---|
| macOS | IOKit `HIDIdleTime` (keyboard, mouse, trackpad) |
| Windows | `GetLastInputInfo` for the signed-in session |
| Linux | GNOME's Mutter IdleMonitor; else a running screen saver or lock (`org.freedesktop.ScreenSaver`); else systemd-logind's `LockedHint` / `IdleHint`. Without any of them `away` never says yes. |

- The decision is made when a connection starts; a push that already asked
  1Password keeps waiting for it.
- Only hosts that know the phone key should be listed: elsewhere the phone's
  key is just refused.
- On Windows the block works with Windows' own OpenSSH
  (`C:/Windows/System32/OpenSSH/ssh.exe`, see above for Git for Windows).

#### Commit signing while away

Commit signing does not read ssh config, so git gets silo-agent as its
signer instead. `silo-agent sign` prints the setup:

```sh
git config --global gpg.format ssh
git config --global gpg.ssh.program /opt/homebrew/opt/silo-agent/bin/silo-agent
```

git then runs silo-agent the way it runs `ssh-keygen -Y sign`:

- **`user.signingkey` is a phone key:** always signed on the phone.
- **Another key, and you are away:** signed on the phone with `sign_key`
  (config.json: a key name or `SHA256:` fingerprint; default the best phone
  key). Add that key to GitHub / GitLab as a *signing* key too, or those
  commits show as unverified.
- **Otherwise, or silo-agent is not running:** the same arguments go to
  `sign_fallback` (config.json; default 1Password's `op-ssh-sign` when it is
  installed, else `ssh-keygen`).
- Checking signatures (`git log --show-signature`, `-Y verify`) goes to
  `ssh-keygen` unchanged.

git runs the signer without `--home`; with a non-default config directory set
`SILO_HOME` for git too.

### Pairing

`silo-agent pair` prints this desktop's **fingerprint** (e.g. `6020-0D67-F930-6555`)
above the QR code. The phone shows it too, so you can check you are pairing
the right computer. After the phone scans the code, the agent asks:

```
Phone "Alice's iPhone" (fingerprint 9B18-5973-2A8B-DA0E) wants to pair. Code: 823 662. Does your phone show the same code? [y/N]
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

### Actions: commands approved on the phone

An action is a saved SSH command, or `git pull|fetch|push` in one repository. When it
runs, the phone's approval shows the exact command, the host or repository, and the key
(PROTOCOL.md §4.1.1).

```sh
# git: runs in DIR against its SSH remote (--remote, default origin)
silo-agent action add app-pull --git ~/src/app -- git pull --ff-only
# ssh: DEST as you would pass it to ssh
silo-agent action add web-restart --ssh deploy@web1 -- sudo systemctl restart web

silo-agent action run app-pull            # prints the command's output, exits with its status
silo-agent action run app-pull --json     # {"exit":0,"output":"<base64>","logins":1}; adds "truncated" and "error" when set
silo-agent action list
silo-agent action show app-pull           # details and an authorized_keys line that pins the command
silo-agent action remove app-pull
```

Flags for `add`:

| Flag | Meaning |
|---|---|
| `--key NAME\|SHA256:...` | Phone key that logs in. Defaults to the only key. |
| `--host-key 'TYPE BASE64'` | Pin this server host key. Default: taken from `known_hosts` when the action is added. |
| `--timeout 10m` | Time limit for a run, approval included. |
| `--max-logins N` | SSH logins one run may make. Default 1 for ssh, 3 for git. |

How a run works:
- **The agent runs the command itself.** `silo-agent action run` asks the running
  agent, so `silo-agent start` or the login service must be up.
- **One key, one run:** ssh and git get a one-shot agent socket (a named pipe on
  Windows) that offers only the action's key. Only processes started by that run can
  use it.
- **Pinned server:** ssh runs with `-F none`, so your `~/.ssh/config` doesn't apply, and
  the pinned host key is used. The ssh log is added to the output.
- **Limits:** logins beyond `--max-logins` are refused. At the timeout, the run and
  every process it started are stopped.
- **The phone checks the request:** it compares the action with the signed SSH login
  data and the server's host key. If they don't match, it warns that the action doesn't
  match the login and tells you to treat it as a plain login.

With the `authorized_keys` line from `action show`, the server runs only that command
for that key, so use a separate key for normal logins. An iPhone app without action
support shows a plain login. `action add` warns about that, and the phone tells the
agent which features it supports.

### Desktop notifications

The agent shows a notification on the desktop when it sends a sign request to
the phone, and replaces it with the outcome: approved, denied, expired (the
phone did not answer), cancelled (the ssh or git client went away) or failed.

| | approved | denied |
|---|---|---|
| title | Signed request from git | Denied on iPhone |
| body | Using key GitHub · approved on iPhone | Git signature from git · key GitHub |

```sh
silo-agent notify            # on or off, and whether this desktop can show them
silo-agent notify off        # saved in config.json ("notifications": false); restarts the agent
silo-agent notify on
silo-agent notify test       # a sample request and its approval
```

- **macOS:** through `SiloAgent.app`, a small helper bundle (no Dock icon) that
  ships next to `silo-agent` in the release archive, or in `libexec` with
  Homebrew. macOS asks once whether "Silo Agent" may send notifications;
  change it later in System Settings › Notifications › Silo Agent. Without
  the bundle (e.g. a `go build` binary) the agent runs without
  notifications and logs why.
- **Windows:** toasts from "Silo" (registered per user under
  `HKCU\Software\Classes\AppUserModelId\pro.neechan.silo.agent`, removed by
  `service uninstall`), through Windows PowerShell. Turn them off per app in
  Settings › System › Notifications.
- **Linux:** `notify-send` (libnotify) when it is on `PATH`; otherwise none.

Notifications never change what is signed: they only report it, and a full
queue or a slow desktop drops them rather than delay a request. Process names
and arguments shown come from the requesting process and are cut to 60
characters with control characters removed.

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
| `keychain` | macOS login Keychain: generic password, service `pro.neechan.silo.agent`, account `identity` (`identity:<8 hex>` for a non-default `--home`), not synced, this device only |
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

`silo-agent service install|uninstall|status|restart` (`silo-agent restart`
is short for `service restart`). The daemon itself is `silo-agent start`;
`silo-agent run`, its old name, still works because auto-start entries
written by 0.1 and 0.2 call it. Run it from the
installed binary, not `go run`. Running `install` again (new flags, new
binary) replaces the running agent. A Homebrew install is registered through
its stable `$(brew --prefix)/opt/silo-agent/bin/silo-agent` path, not the
versioned Cellar directory that `brew upgrade` deletes.

- **macOS:** LaunchAgent `~/Library/LaunchAgents/pro.neechan.silo.agent.plist`
  (restarted on crash). Logs go to `~/Library/Logs/silo/agent.log`.
  `--set-env` makes the agent run `launchctl setenv SSH_AUTH_SOCK …` while it
  runs, so GUI apps (VS Code, Tower, …) started afterwards use Silo.
- **Windows:** no admin rights needed. It writes the HKCU `…\CurrentVersion\Run`
  value `SiloAgent` pointing at `silo-agentw.exe` (a console-less build) next to
  `silo-agent.exe`, and starts the agent now. Logs go to
  `%LOCALAPPDATA%\silo\agent.log`. `--set-env` sets the user `SSH_AUTH_SOCK` to
  the pipe. Build both binaries with `make windows`; without
  `silo-agentw.exe` the console binary is used and a window stays open. Both
  carry the Silo icon and version details (Task Manager, Startup apps,
  Properties), from `cmd/silo-agent/winres/`, compiled by `make` with go-winres.
- **Linux:** systemd user unit `~/.config/systemd/user/silo-agent.service`
  (`Restart=on-failure`); logs via `journalctl --user -u silo-agent`.

Caveats per OS:

- **macOS:** `bootstrap` needs the GUI session (`gui/<uid>`): over SSH
  without a console login it fails. On macOS 13+ the user can switch the agent
  off under System Settings › General › Login Items & Extensions ("Allow in the
  Background"); `bootstrap` then keeps failing with an I/O error, and the
  install error says where to look. macOS shows a "Background Items Added"
  notice on install. Ad-hoc-signed builds appear as an unidentified developer
  there, and the Keychain asks for access again after each upgrade
  (Developer ID builds do neither; see `RELEASING.md`). Before
  `brew uninstall`, run `service uninstall`, or launchd keeps trying to start
  a missing binary.
- **Windows:** the Run value starts the agent at the next sign-in only for
  this user, and only from a path that stays put (the winget package folder
  does). Task Manager › Startup apps (or Settings › Apps › Startup) can
  disable it without deleting it; `service status` and `install` report that,
  and it must be re-enabled there. A running `silo-agentw.exe` makes a plain
  `winget upgrade` fail; `silo-agent update` moves it aside first, or stop
  the agent before running winget yourself. Over SSH (Win32-OpenSSH runs
  outside your desktop session and ends the processes it started at logout),
  `service install`, `restart` and `update` start the agent in your desktop
  session through a one-time scheduled task (`schtasks /IT`, deleted right
  after); if you are not signed in on the PC they say so and leave a running
  agent alone. The built-in "OpenSSH
  Authentication Agent" service owns `\\.\pipe\openssh-ssh-agent`; Silo uses its
  own pipe unless you set `pipe_name`, and `--set-env` points `SSH_AUTH_SOCK`
  at it (Windows' `ssh.exe` honours that variable).
- **Linux:** a systemd user unit starts with your first login session and
  stops with the last one. For an always-on agent (headless box, reached over
  SSH) run `loginctl enable-linger $USER`. Without a user manager (SSH login
  without lingering, WSL without systemd, containers) or without systemd at all
  (Alpine/OpenRC, Void/runit), `install` fails with a hint; start
  `silo-agent start --log-file …` from your session's autostart instead.
  `--set-env` is not automated: export `SSH_AUTH_SOCK` in your shell profile,
  or put `SSH_AUTH_SOCK=<socket>` in `~/.config/environment.d/silo.conf` for
  graphical sessions. GNOME's `gcr-ssh-agent` / gnome-keyring may set
  `SSH_AUTH_SOCK` to their own socket and override it
  (`systemctl --user disable --now gcr-ssh-agent.socket`).

`start --log-file PATH` writes logs to a 0600 file, rotated at 5 MiB with one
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
  (400/401/410) within a minute lock that IP out for 5 minutes. A repeat (409)
  doesn't count: the phone may send one answer both ways. At most 32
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
go run ./cmd/silo-agent start --log-level debug

# 4. terminal C: pair, then hand the printed silo:// URL to the fake phone
#    (it registers its push token at the relay from the QR and sends a grant; --no-grant to skip)
go run ./cmd/silo-agent pair --no-qr          # answer y once the fake phone prints the same code
go run ./cmd/silo-fakephone pair 'silo://p/...'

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
make linux-amd64 VERSION=1.2.3   # one target, as CI builds it (RELEASING.md)
SILO_KEYCHAIN_TEST=1 go test ./internal/secretstore -run Keychain -v   # real login Keychain, opt-in, cleans up
```

`internal/proto` also checks `../proto/vectors/envelope_swift.json` (sealed by
the iOS code) when that file exists.

The tests never touch the real Keychain unless `SILO_KEYCHAIN_TEST=1` is set.
They use the file or in-memory identity store. The dev loop above uses
`--identity-store file`. Without it, `auto` puts a dev identity (account
`identity:<hash of $SILO_HOME>`) in your login Keychain.
