# Silo

Your iPhone as an SSH agent. SSH keys are generated inside the iPhone Secure
Enclave and never leave it. Desktops (macOS, Windows) run `silo-agent`, which
speaks the normal OpenSSH agent protocol. Each signature request (`git push`,
`ssh host`, `git commit -S`) shows up on the phone, and you approve it with Face ID.

Inspired by [Secretive](https://github.com/maxgoedjen/secretive) (MIT); parts of
its SSH and Secure Enclave code are forked into `ios/SiloKit`.

```
ssh / git ─► silo-agent ──push (E2E encrypted)──► relay Worker ─► APNs ─► iPhone
                 ▲                                                         │ Face ID
                 └──────── response over Tailscale (or relay fallback) ────┘
```

| Dir | What | Stack |
|---|---|---|
| `proto/` | Wire protocol spec + cross-language test vectors | — |
| `agent/` | Desktop daemon + CLI (`silo-agent`), dev phone simulator | Go 1.27 |
| `ios/` | iPhone app, Notification Service Extension, `SiloKit` package | Swift 6, iOS 18+ |
| `relay/` | Stateless push + WebSocket relay | Cloudflare Workers + Durable Objects, TypeScript |

## Security model

- The private SSH keys are non-exportable Secure Enclave P-256 keys
  (`ecdsa-sha2-nistp256`), with a per-key policy: Face ID on every use, or
  device unlocked + tap.
- Desktop and phone pair by QR code. After that, every message is HPKE-encrypted
  and ECDSA-signed end to end. The relay only sees ciphertext and an APNs token.
- The phone classifies what it is signing on its own (git signature vs. SSH login
  to which host). Process info sent by the desktop is shown only as advisory.
- The desktop checks every returned signature before handing it to ssh or git.

See [`proto/PROTOCOL.md`](proto/PROTOCOL.md) for the full specification.

## Development

```bash
# Go agent
cd agent && go test -race ./...

# Swift package
cd ios/SiloKit && swift test

# Relay
cd relay && bun install && bunx vitest run
```
