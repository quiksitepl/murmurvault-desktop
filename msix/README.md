# MSIX packaging (M0)

Windows ships only through the Microsoft Store (plan Q4). Tauri has no MSIX
target, so the package is built with Microsoft's
[`winapp` CLI](https://github.com/microsoft/WinAppCli) from the Tauri exe and
[`Package.appxmanifest`](Package.appxmanifest).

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

## Local test install (developer certificate)

Run in PowerShell from the repo root. You need the Windows build: the
`murmurvault-dev-windows` CI artifact (`murmurvault-desktop.exe`), or a local
`npm run build:debug` / `npm run build:release`.

```powershell
winget install Microsoft.winappcli --source winget

# Stage the package folder.
New-Item -ItemType Directory -Force msix\dist | Out-Null
Copy-Item path\to\murmurvault-desktop.exe msix\dist\
Copy-Item msix\Package.appxmanifest msix\dist\
Copy-Item -Recurse -Force msix\Assets msix\dist\

# Self-signed cert whose subject equals the manifest Publisher.
# winapp reads the Publisher from the manifest; default password "password".
winapp cert generate --manifest msix\Package.appxmanifest --output msix\devcert.pfx --if-exists skip
# Elevated PowerShell (adds the cert to LocalMachine\TrustedPeople):
winapp cert install msix\devcert.pfx

winapp pack msix\dist --manifest msix\Package.appxmanifest --cert msix\devcert.pfx --output msix\MurmurVault_0.1.0.0_x64.msix
Add-AppxPackage msix\MurmurVault_0.1.0.0_x64.msix
```

Start **MurmurVault** from the Start menu. To remove it:
`Get-AppxPackage PatrykImioa.MurmurVault | Remove-AppxPackage`.

`*.pfx`, `*.cer` and `msix/dist` are git-ignored. Never commit the cert.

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

## Store upload (unsigned)

The Store re-signs packages, so the upload is unsigned:

```powershell
winapp pack msix\dist --manifest msix\Package.appxmanifest --no-sign --output msix\MurmurVault_0.1.0.0_x64.msix
```

A multi-arch bundle comes later (M4):
`winapp pack .\publish\x64 .\publish\arm64 --no-sign`.

## Notes

- **WebView2:** the MSIX does not bundle WebView2. Windows 11 has it built in.
  Windows 10 22H2 normally has it through Edge. If the app opens to a blank
  window, install the Evergreen runtime.
- **Version:** `Version` must be four parts and must increase on every Store
  upload.
- **Assets:** generated from the app icon by `npx tauri icon`. The final
  Store tiles (wide, splash, scaled variants) are M4 work
  (`winapp manifest update-assets <image>`).
