# Security policy

Silo holds the keys you sign in with, so security reports are welcome and
taken seriously.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through GitHub:
**Security › Report a vulnerability** on this repository
(<https://github.com/leros1337/silo/security/advisories/new>).

Include what you found, how to reproduce it, and which component and version
it affects (`silo-agent version`, the app version from Settings › About, or the
relay's `GET /v1/info`). You should get a first answer within a week. Fixes
are released before details are published, and reporters are credited unless
they prefer not to be.

## Scope

- `agent/`: the desktop agent and CLI (`silo-agent`)
- `ios/`: the Silo iPhone app and its notification extension
- `relay/`, `relayd/`: the relay (the public instance at
  `https://silo-relay.neechan.pro` and self-hosted builds)
- `proto/`: the protocol (`proto/PROTOCOL.md`) and its implementations
- release integrity: the release workflow, signed checksums and attestations

The relay is untrusted by design (PROTOCOL.md): a relay that can read or forge
messages, link users to the servers they sign in to, or wake a phone without a
valid grant is a vulnerability. So is anything that gets a signature without
the user's approval on the phone, or leaks private key material.

A timed approval (PROTOCOL.md §4.4.1) is such an approval, for what it shows and
until it ends. Programs on the approved desktop can use it within that scope;
that is a documented limit. A signature outside its desktop, key, scope or time,
or for any other kind of key, is a vulnerability.

Test keys and vectors in `proto/vectors/` are intentionally public and are not
secrets.
