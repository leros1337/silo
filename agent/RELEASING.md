# Releasing silo-agent

Releases come only from `.github/workflows/agent-release.yml`, started by hand
from an `agent/vX.Y.Z` tag on `main`:

```sh
git tag -s agent/v0.2.0 -m "silo-agent 0.2.0"    # -s: signed tag (optional, recommended)
git push origin agent/v0.2.0
# GitHub › Actions › agent-release › Run workflow › Use workflow from › Tags › agent/v0.2.0
```

A `-rc.1` style suffix makes a prerelease: no Homebrew/winget update, and
`silo-agent update` ignores it unless run with `--pre`.

| job | runs on | secrets | does |
|---|---|---|---|
| prepare | ubuntu | none | checks the tag format and that the commit is on `main`, writes the changelog |
| test | ubuntu, macOS, Windows | none | `go mod verify`, vet, tests (`-race` except Windows), govulncheck |
| build | ubuntu (linux, windows), macOS (darwin, cgo) | none | `make -C agent <os>-<arch>`, smoke test of native builds |
| sign-macos | macOS | `release` env | Developer ID signature + notarization of `silo-agent` and `SiloAgent.app` (the notification helper, stapled) (only with `MACOS_SIGN=true`) |
| release | ubuntu | `release` env | archives, `checksums.txt`, its ed25519 signature, provenance attestation, GitHub release |
| homebrew | ubuntu | `release` env | pushes `Formula/silo-agent.rb` to the tap |
| winget | Windows | `release` env | `wingetcreate update --submit` |

The changelog groups the conventional-commit subjects since the previous
`agent/v*` tag that touch `agent/` or `proto/`, including commits from merged
branches, and lists the merge commits separately.

## One-time setup

### 0. Make the repository public

Release assets of a private repository cannot be downloaded without a token,
so Homebrew, winget's validation pipeline and `silo-agent update` would all
get 404. Artifact attestations, tag rulesets and environment reviewers also
need a public repository on the Free plan. If the code must stay private,
publish releases to a separate public repository instead (change
`update.DefaultAPI`, the formula `repo` argument and `GH_REPO` in the workflow).

### 1. Release signing key (required)

```sh
cd agent && go run ./cmd/silo-release-sign genkey
```

- private key → `release` environment secret `SILO_RELEASE_SIGNING_KEY`;
  also keep an offline copy (password manager).
- public key → `releaseKeys` in `agent/internal/update/keys.go`, committed
  before the first release. The release job refuses to publish if the
  signature does not verify against those keys.

Rotation: add the new public key, release once (still signed with the old
key), switch the secret, release, then remove the old key.

### 2. `release` environment

Settings › Environments › New environment `release`:

- **Required reviewers:** yourself. Every publish then waits for a click,
  so a stolen token that dispatches the workflow cannot release on its own.
- **Deployment branches and tags:** *Selected* › add tag rule `agent/v*`.
  Environment secrets are then only handed to runs on those tags.
- Secrets: `SILO_RELEASE_SIGNING_KEY`, plus the optional ones below.

### 3. Repository settings

- **Rulesets** › tag ruleset for `agent/v*`: restrict creation, update and
  deletion to admins; block force pushes. Branch ruleset for `main`: require
  pull requests (or at least block force pushes and deletion).
- **Releases › Immutable releases:** on. Published assets and their tag can no
  longer be changed or deleted, and GitHub adds a release attestation (below).
- **Actions › General:** "Allow actions created by GitHub" and
  "…by verified creators" only (the workflow uses actions/* only); require
  approval for workflows from outside collaborators; default
  `GITHUB_TOKEN` permissions **read**; leave "Allow GitHub Actions to create
  and approve pull requests" off.
- **Code security:** Dependabot alerts and security updates on; secret
  scanning and push protection on.

### 4. Homebrew (optional)

The formula goes into the existing tap `leros1337/homebrew-tap`
(`brew install leros1337/tap/silo-agent`).

```sh
ssh-keygen -t ed25519 -N "" -C "silo release → homebrew-tap" -f tap_deploy_key
gh repo deploy-key add tap_deploy_key.pub --repo leros1337/homebrew-tap --allow-write --title "silo agent-release"
gh secret set HOMEBREW_TAP_DEPLOY_KEY --env release --repo leros1337/silo < tap_deploy_key
gh variable set HOMEBREW_TAP --repo leros1337/silo --body leros1337/homebrew-tap
rm tap_deploy_key tap_deploy_key.pub
```

A deploy key can write to that single repository only, unlike a PAT.

### 5. winget (optional)

See `packaging/winget/README.md`: the first version is submitted by hand,
then set `WINGET_PACKAGE_ID=leros1337.SiloAgent` and the `WINGET_TOKEN`
secret (classic PAT with `public_repo`; use a bot account if you can, since
the token can push to every public repository of its owner).

### 6. macOS signing (optional, strongly recommended)

Without it the macOS binary is ad-hoc signed. The login Keychain ties the
identity item's access list to the binary's code signature, so every
upgrade shows an "allow access" prompt again, and macOS lists the login item
as coming from an unidentified developer. With a Developer ID signature the
designated requirement (team ID + identifier `pro.neechan.silo.agent`) stays
the same across versions.

- Developer ID Application certificate exported as .p12 →
  `MACOS_CERT_P12_BASE64` (`base64 -i cert.p12 | pbcopy`) and `MACOS_CERT_PASSWORD`.
- App Store Connect API key (Developer role is enough) → `ASC_KEY_P8`
  (file content), `ASC_KEY_ID`, `ASC_ISSUER_ID`.
- Variables: `MACOS_SIGN=true`, `MACOS_SIGN_IDENTITY="Developer ID Application: Name (TEAMID)"`.

## Supply-chain controls in the workflow

- Manual dispatch from a tag only; the tagged commit must be on `main`.
- Every action pinned to a full commit SHA (Dependabot bumps them, after a
  7-day cooldown). Only `actions/*` are used; `wingetcreate.exe` is a pinned
  release checked against its SHA-256.
- `permissions: {}` at the top; each job asks for the least it needs. Build
  and test jobs have no secrets and read-only tokens; only `release` can write.
- `persist-credentials: false` on every checkout, no `pull_request_target`,
  no `${{ }}` inside `run:` scripts (inputs go through `env:`).
- No caches anywhere in the pipeline (cache poisoning), `GOTOOLCHAIN=local`,
  `-mod=readonly`, `go mod verify`, sum.golang.org checks, govulncheck.
- `-trimpath` builds and reproducible archives (sorted, fixed owner and mtime).
- Secrets live in the `release` environment, behind reviewers and a tag rule.
- Checked with `actionlint` and `zizmor --persona=auditor` (no findings):

  ```sh
  actionlint && uvx zizmor --persona=auditor .github/
  ```

Further hardening worth considering: a PR workflow running the same tests
plus actionlint/zizmor; `step-security/harden-runner` with an egress
allowlist (adds a third-party action with root on the runner, so weigh it);
OpenSSF Scorecard; Authenticode-signing the Windows binaries (Azure Trusted
Signing) to avoid SmartScreen warnings and Defender false positives.

## Attestations

Two kinds, both verifiable with `gh`:

**Build provenance (artifact attestation)**, made by the `release` job with
`actions/attest`. It is a Sigstore-signed SLSA v1 provenance statement binding
each archive, `checksums.txt` and every raw binary to this repository, this
workflow file, the tag and the commit. On a public repository it is logged in
the public Rekor transparency log. Verify:

```sh
gh attestation verify silo-agent_0.2.0_linux_amd64.tar.gz --repo leros1337/silo \
  --signer-workflow leros1337/silo/.github/workflows/agent-release.yml \
  --source-ref refs/tags/agent/v0.2.0

# works on an installed binary too (raw binaries are attested as well)
gh attestation verify "$(brew --prefix)/bin/silo-agent" --repo leros1337/silo
```

`--signer-workflow` matters: without it, any workflow in the repository could
have produced a valid attestation. This is SLSA Build Level 2. For Level 3,
move the build into a reusable workflow (`workflow_call`) and verify with
`--signer-workflow` pointing at it, so the build steps cannot be changed by
the calling workflow.

Offline verification (air-gapped machines): `gh attestation download` the
bundle and `gh attestation trusted-root`, then `gh attestation verify --bundle
… --custom-trusted-root …`.

SBOM attestation: generate CycloneDX with
`go run github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@<pinned> app -json -main cmd/silo-agent ./agent`
and add a second `actions/attest` step with `sbom-path:`.

**Release attestation**, made by GitHub itself when an immutable release is
published (no workflow change needed). It records the tag, commit and the
digest of every asset:

```sh
gh release verify agent/v0.2.0 --repo leros1337/silo
gh release verify-asset agent/v0.2.0 silo-agent_0.2.0_linux_amd64.tar.gz --repo leros1337/silo
```

**`checksums.txt.sig`** is what `silo-agent update` checks: an ed25519
signature from the key in the `release` environment, verified against the
public keys compiled into the running agent. It does not depend on GitHub or
Sigstore being reachable or uncompromised. Verifying the Sigstore attestation
inside the agent (sigstore-go) would add a large dependency tree to a
security-sensitive binary, so the agent uses the small embedded-key check and
people who want provenance use `gh attestation verify`.
