# winget manifests

Templates for the **first** submission of `leros1337.SiloAgent` to
[microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs) (0.1.0 was
submitted as [#498375](https://github.com/microsoft/winget-pkgs/pull/498375)).
After that package exists, the `winget` job in
`.github/workflows/agent-release.yml` submits every new release with
`wingetcreate update`. Schema: 1.28.0 (what winget-pkgs asks for).

First submission, on Windows, after the first `agent/v*` release is published:

```powershell
# 1. set PackageVersion, the URLs and InstallerSha256 (from checksums.txt) in the three files
winget validate --manifest packaging\winget
winget install --manifest packaging\winget   # needs: winget settings --enable LocalManifestFiles
silo-agent version
winget uninstall leros1337.SiloAgent

# 2. open the pull request (forks winget-pkgs into your account)
wingetcreate submit --token <classic PAT, public_repo> packaging\winget
```

Then set the repository variable `WINGET_PACKAGE_ID=leros1337.SiloAgent` and
the `release` environment secret `WINGET_TOKEN`.

## Behaviour users should know

- `winget install leros1337.SiloAgent` puts both binaries in
  `%LOCALAPPDATA%\Microsoft\WinGet\Packages\leros1337.SiloAgent_…\` and links
  `silo-agent` into `%LOCALAPPDATA%\Microsoft\WinGet\Links`. That folder does
  not change between versions, so the HKCU Run value written by
  `silo-agent service install` survives upgrades.
- **Upgrade:** `silo-agent update` does it: it moves the running
  `silo-agent.exe` / `silo-agentw.exe` out of the package folder (winget cannot
  delete a running .exe), runs `winget upgrade --id leros1337.SiloAgent
  --exact`, puts the old files back if winget fails, and restarts the agent.
  A plain `winget upgrade` fails while the agent runs: stop it first
  (`silo-agent service uninstall`, upgrade, `silo-agent service install`).
- **Uninstall:** winget cannot run cleanup for portable packages. Run
  `silo-agent service uninstall` before `winget uninstall leros1337.SiloAgent`,
  or the Run value stays behind pointing at a missing file. Your config in
  `%AppData%\silo` (paired phones, DPAPI-protected identity) is kept; delete it
  by hand to forget the pairing.
