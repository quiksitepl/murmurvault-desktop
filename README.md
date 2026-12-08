# MurmurVault desktop

Desktop companion for [MurmurVault](https://murmurvault.com) on macOS 15+ and
Windows 10 22H2 / 11. It is built with Tauri 2: a Rust core with the system
webview, and a Vue 3 + TypeScript + Vite + Tailwind 4 UI.

**Status: v1 feature-complete (M0–M4).** The app covers browsing, copying,
auto-type, the search palette, soft writes, top reveal and settings.
Releases: a notarized DMG on GitHub Releases with in-app updates (macOS),
and the Microsoft Store (Windows). See [`docs/release.md`](docs/release.md),
the [release checklist](docs/release-checklist.md) and the
[Store listing](docs/store-listing.md).

Dev bundles (`com.murmurvault.desktop.dev`) talk to
`https://staging.murmurvault.com`, every other build to
`https://murmurvault.com`. Debug builds can point elsewhere with
`MURMURVAULT_WEB_ORIGIN=https://…`.

## Layout

| Path | What |
|---|---|
| `crates/core` | Vault crypto (Argon2id, XChaCha20-Poly1305, PRF KEK, team `t1`), no Tauri. Byte-compatible with the web client and checked by vendored golden vectors. See [its README](crates/core/README.md). |
| `crates/client` | `/api/v1` client (reqwest + rustls with the OS certificate verifier; Rust is the only HTTP client), RFC 8252 loopback sign-in with PKCE, the device token in the macOS data-protection keychain / Windows Credential Manager, and the session rules (401 wipe, 423 frozen, 426 update) with a marker-guarded account wipe. No Tauri. |
| `crates/input` | Global-chord parsing and validation, and auto-type (macOS CGEvent Unicode, Windows SendInput `KEYEVENTF_UNICODE`) with the safety checks. |
| `src-tauri` | Tauri app: commands, hotkeys, platform probes (`src/platform/{macos,win}.rs`), config, capabilities. |
| `src` | Vue 3 UI: the main window and the palette; `src/lib/` holds the typed command wrappers. |
| `tests` | Vitest (Tauri commands mocked). |
| `msix` | MSIX manifest with the Store identity, plus `winapp` packaging steps (`scripts/msix.mjs` stages a package). |
| `docs` | Release process, release checklist, Store listing text, the M0 report and the Windows test checklist. |

## Prerequisites

- Rust 1.98.1. `rust-toolchain.toml` pins it, and rustup installs it
  automatically.
- Node 22 and npm.
- macOS: Xcode Command Line Tools.
- Windows: Visual Studio Build Tools (C++ workload) and WebView2 (built into
  Windows 11).

## Build and run

```sh
npm ci
npm run dev            # dev app (com.murmurvault.desktop.dev, "MurmurVault Dev"), hot reload
npm run build:debug    # unsigned debug bundle: .app + .dmg on macOS, NSIS on Windows
npm run build:dev:signed  # macOS: debug bundle signed with the Apple Development identity + dev profile
npm run build:release  # release build + updater artifacts (needs TAURI_SIGNING_PRIVATE_KEY; CI does this)
```

On macOS `build:debug` is ad-hoc signed, so its Accessibility grant is tied to
that exact binary and is lost on every rebuild. `build:dev:signed` signs with
the Apple Development certificate and the `.dev` provisioning profile
(`scripts/prepare-signing.sh` copies it from
`~/Library/MobileDevice/Provisioning Profiles`), so the grant survives
rebuilds and passkeys / the Secure Enclave keychain group work. Switching from
an ad-hoc build to a signed one once needs
`tccutil reset Accessibility com.murmurvault.desktop.dev` and a new grant.

Releases: push a `v*` tag (or run the *Release (macOS)* workflow by hand).
The job runs in the gated `release` environment and publishes a notarized,
stapled universal DMG plus the updater feed to GitHub Releases.

`npm run dev` and `build:debug` use `src-tauri/tauri.dev.conf.json`, which
turns on the `probe` cargo feature and the `probe` capability. Those builds
have the M0 probes: typing, sensitive clipboard, capture exclusion, and on
Windows WebAuthn/Hello. Release builds have neither the commands nor the
permissions.
Each binary carries a marker for its feature set;
`node scripts/check-probe-free.mjs <exe>` fails on a probe build. Store
packaging runs it before packing (see [`msix/`](msix/README.md)).

In probe builds, set `MURMURVAULT_PROBE_REPORT=/path/file.jsonl` to append
probe results to a file: startup status, the crypto self-test, and hotkey and
auto-type events. Window titles and the typed text are never logged.

## Checks (same as CI)

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked   # includes all golden crypto vectors
npm run typecheck
npm test
```

CI runs these on `macos-latest` and `windows-latest` and builds unsigned
debug bundles as workflow artifacts. PR workflows have no signing and no
access to the `release` environment.

## Identity

| | |
|---|---|
| Bundle id | `com.murmurvault.desktop` (dev: `com.murmurvault.desktop.dev`) |
| macOS distribution | Notarized DMG + `tauri-plugin-updater` from GitHub Releases |
| Windows distribution | Microsoft Store MSIX (`PatrykImioa.MurmurVault`, see [`msix/`](msix/README.md)) |

## Security

The webview never holds vault keys: crypto, copy and auto-type run in Rust.
The settings that enforce this:

- A strict CSP with no remote origins and no inline script.
- Per-command capabilities.
- `freezePrototype`.
- Devtools only in debug builds.

Please report vulnerabilities privately to the maintainers, not in public
issues.

## License

[GPL-3.0-only](LICENSE).
