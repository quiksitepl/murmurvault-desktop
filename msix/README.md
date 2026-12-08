# MSIX packaging

Windows ships only through the Microsoft Store (plan Q4). Tauri has no MSIX
target, so the package is built with Microsoft's
[`winapp` CLI](https://github.com/microsoft/WinAppCli) from the Tauri exe and
[`Package.appxmanifest`](Package.appxmanifest).

**Store packages come from CI.** The release workflow builds the unsigned
x64 + ARM64 `.msixbundle` for every `v*` release; see
[`docs/release.md`](../docs/release.md). The PR CI job `MSIX bundle`
packs the same way from debug builds, so a broken manifest or staging step
shows up before a release. The steps below are for local tests.

Every package folder is staged by
[`scripts/msix.mjs`](../scripts/msix.mjs):

```sh
node scripts/msix.mjs stage --exe <murmurvault-desktop.exe> --arch x64|arm64 --version <X.Y.Z[-pre]> --out <empty dir>
```

It refuses a probe build, an exe of the other architecture and a manifest
whose identity differs from the table below. It writes the manifest with
`Version="X.Y.Z.0"` and the architecture, next to the exe and `Assets`.
The `Version` and `ProcessorArchitecture` in the checked-in manifest are
placeholders.

The manifest carries the reserved Partner Center identity. It is public data,
not a secret:

| Field | Value |
|---|---|
| Identity Name | `PatrykImioa.MurmurVault` |
| Identity Publisher | `CN=D5920F43-B9F3-441C-96C8-9AC6A051130F` |
| PublisherDisplayName | `Patryk Imioła` |
| Package Family Name | `PatrykImioa.MurmurVault_3379qa26eyekc` |
| Store ID | `9P5RKQ41XW0K` |

Name and Publisher must match Partner Center exactly, or the upload is
rejected. Do not edit them.

## Two staging folders

The Store package and the local test package are staged in **separate**
folders, because they hold different executables:

| Folder | Executable | Use |
|---|---|---|
| `msix\dev` | any build, including the probe build (`murmurvault-dev-windows` CI artifact, `npm run build:debug`) | sideload testing on your own machine only |
| `msix\store` | the probe-free release exe only (`target\release\murmurvault-desktop.exe`) | Store upload |

Probe builds expose test IPC (typing arbitrary text, clipboard, WebAuthn and
Hello probes). They must never reach the Store. Never copy an exe from
`msix\dev` (or the CI artifact) into `msix\store`.

## Local test install (developer certificate)

Run in PowerShell from the repo root.

```powershell
winget install Microsoft.winappcli --source winget

# Stage the test package folder.
New-Item -ItemType Directory -Force msix\dev | Out-Null
Copy-Item path\to\murmurvault-desktop.exe msix\dev\
Copy-Item msix\Package.appxmanifest msix\dev\
Copy-Item -Recurse -Force msix\Assets msix\dev\

# Self-signed cert whose subject equals the manifest Publisher.
# winapp reads the Publisher from the manifest; default password "password".
winapp cert generate --manifest msix\Package.appxmanifest --output msix\devcert.pfx --if-exists skip
# Elevated PowerShell (adds the cert to LocalMachine\TrustedPeople):
winapp cert install msix\devcert.pfx

winapp pack msix\dev --manifest msix\Package.appxmanifest --cert msix\devcert.pfx --output msix\MurmurVault_dev_x64.msix
Add-AppxPackage msix\MurmurVault_dev_x64.msix
```

Start **MurmurVault** from the Start menu. To remove it:
`Get-AppxPackage PatrykImioa.MurmurVault | Remove-AppxPackage`.

`*.pfx`, `*.cer`, `*.msix`, `msix/dev` and `msix/store` are git-ignored. Never commit the cert.

### Fallback: no `winapp cert` on this machine

```powershell
$c = New-SelfSignedCertificate -Type Custom -Subject "CN=D5920F43-B9F3-441C-96C8-9AC6A051130F" `
  -KeyUsage DigitalSignature -FriendlyName "MurmurVault dev" -CertStoreLocation Cert:\CurrentUser\My `
  -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3", "2.5.29.19={text}")
$pw = ConvertTo-SecureString -String password -Force -AsPlainText
Export-PfxCertificate -Cert $c -FilePath msix\devcert.pfx -Password $pw
# Elevated:
Import-PfxCertificate -FilePath msix\devcert.pfx -CertStoreLocation Cert:\LocalMachine\TrustedPeople -Password $pw
```

## Store package by hand (unsigned, probe-free)

Normally the release workflow builds this. To build one locally, use the
release exe (no `probe` feature, no dev config). `scripts/msix.mjs` checks
the build marker compiled into the exe (`PROBE_IPC_MARKER` in
`src-tauri/src/commands.rs`) and stops on a probe build or an exe with no
marker.

```powershell
npm ci
npm run tauri -- build --no-bundle            # target\release\murmurvault-desktop.exe, release feature set

Remove-Item -Recurse -Force msix\store -ErrorAction SilentlyContinue
node scripts\msix.mjs stage --exe target\release\murmurvault-desktop.exe --arch x64 --version 0.1.0 --out msix\store
if ($LASTEXITCODE -ne 0) { throw "not stageable for the Store" }

# The Store re-signs packages, so the upload is unsigned.
winapp pack msix\store --no-sign --output msix\MurmurVault_0.1.0.0_x64.msix
```

CI checks the marker itself on every PR: the probe bundle must carry the
probe marker and a build without the feature only the probe-free one.

A multi-arch bundle is two staged folders packed together:
`winapp pack <x64 dir> <arm64 dir> --no-sign --output MurmurVault.msixbundle`.
Each folder's own manifest is used, and the architecture is read from each
exe.

## Notes

- **WebView2:** the MSIX does not bundle WebView2. Windows 11 has it built in.
  Windows 10 22H2 normally has it through Edge. If the app opens to a blank
  window, install the Evergreen runtime.
- **Version:** `Version` must be four parts, the first not 0 and the last
  0, and must increase on every Store upload. `scripts/msix.mjs` maps
  `X.Y.Z` to `X.Y.Z.0`; a pre-release maps to the same number, so
  pre-release packages are for sideloading only, and so are `0.x` ones
  (`node scripts/msix.mjs store-check --version <v>` says why). The
  `0.1.0` in the commands above is a sideload example.
- **Assets:** generated from the app icon by `npx tauri icon`. The final
  Store tiles (wide, splash, scaled variants) are M4 work
  (`winapp manifest update-assets <image>`).
