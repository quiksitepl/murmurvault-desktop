# M0 spike report

Status as of 2026-12-04. This pass covers everything that can be verified
without Apple Developer approval. The Windows-native code is written and
compiled in CI; the Windows runs themselves wait on
[`m0-windows-checklist.md`](m0-windows-checklist.md).

**Preliminary verdict: GO-with-changes.** Nothing seen so far blocks the plan.
The crypto core matches the web byte for byte, and the Tauri shell, hotkeys
and probes build on both OSes. The changes are listed [below](#changes-to-the-plan).
The verdict turns into NO-GO only if the Windows run shows that Win11 native
PRF does not work at all (that would trigger plan Q21's browser-hop fallback),
or that Hello signatures are not deterministic (that would rework quick unlock
from Q14).

## Verified

### Crypto core (`crates/core`, PR #1)

- **All golden vectors pass:** the private set (7 records) and the team set
  (`t1`). They are vendored from the web at `aa6e86c` and pinned by sha256.
  CI is green on macOS and Windows.
- **Byte-identical, including generation.** The tests reproduce both web
  vector generators exactly: they replay libsodium's deterministic RNG and
  compare every wrapped key, ciphertext, sealed box and signature byte for
  byte. That covers encryption, not just decryption.
- **Differential check (run locally, not committed):** 1,020 random cases
  against `libsodium-wrappers-sumo` all matched. The cases covered:
  - Argon2id with memory sizes that are not a whole number of KiB
  - `crypto_kdf` with random 64-bit subkey ids
  - AEAD with AAD
  - 200 libsodium sealed boxes opened
  - Ed25519 keys and signatures
  - generichash at 16, 24 and 32 bytes

  No divergence found.
- **Independent review:** two passes by a delegated Codex reviewer. The first
  found 2 medium and 5 low issues; all are fixed. The re-check found 3: two
  are fixed, and one (zeroize gaps inside third-party crates) is accepted and
  documented in `crates/core/README.md`.
- **Key handling:** keys live in zeroize-on-drop types with redacted `Debug`.
  Parsing hardening:
  - BOM handling
  - lone-surrogate repair that never merges keys
  - canonical Ed25519 public keys
  - all-zero X25519 shared secret rejected
  - strict base64url
- **Push protection:** GitHub flagged a fake `sk_live_…EXAMPLE` string inside
  the vector fixture. The fixture has to stay byte-identical, so it was pushed
  through a one-off push-protection bypass with reason `used_in_tests`. No repo
  settings were changed. This is recorded in the PR #1 body.

### Shell (`src-tauri`, PR #2)

- Tauri 2.13 + Vue 3.5 + Vite 7 + Tailwind 4, with a Rust workspace of
  `core`, `input` and the app crate. License is GPL-3.0-only in `Cargo.toml`
  and `package.json`.
- Bundle ids are `com.murmurvault.desktop` and the dev variant `.dev`
  (product name "MurmurVault Dev").
- **Strict CSP:** `default-src 'none'`, scripts and styles only from `'self'`,
  connections only to Tauri IPC. `freezePrototype` is on.
  - Verified in the built bundle: the page loads and reaches Rust over IPC
    under the production CSP.
  - Each command needs its own permission (`build.rs` + `capabilities/main.json`).
  - The release build has no devtools (the Tauri `devtools` feature is off).
- **Updater:** `tauri-plugin-updater` is configured on macOS only, with the
  pubkey from plan §6 and the endpoint
  `https://github.com/quiksitepl/murmurvault-desktop/releases/latest/download/latest.json`.
  `build:release` sets `createUpdaterArtifacts`. Windows updates go through
  the Store.
- **CI:** rustfmt, clippy `-D warnings`, `cargo test` on macOS and Windows,
  Vitest and typecheck, and an unsigned `tauri build --debug` on both OSes
  with the bundles uploaded as artifacts. No signing, no secrets, and no
  `release` environment in PR workflows.
- **Local results on this Mac (arm64):**
  - All of the above pass, plus `cargo clippy --target x86_64-pc-windows-msvc`
    for the Windows-only code.
  - `npm run build:debug` produces `MurmurVault Dev.app` and the `.dmg`.
  - In the bundle, the crypto self-test passes: PRF → MK unwrap, then 4 soft
    payloads decrypted from the vectors.

### macOS probes (this Mac: macOS 27, Polish Pro layout)

| Probe | Result |
|---|---|
| Global hotkeys ⌃⌘A / ⌃⌘K | **Registered** in the built app; no conflict reported. |
| Chord validator | Unit-tested. It rejects Ctrl+Alt (AltGr) on Windows, bare ⌥ / ⇧⌥ on macOS, modifier-less chords, and the listed OS-reserved chords. |
| Accessibility check | Works. It correctly reports **not granted**, and auto-type refuses with `NOT_PERMITTED` instead of typing nothing silently. |
| Secure Input detection | Works. A helper that turned on `EnableSecureEventInput` flipped `secure_input` to true, then false. **Caveat:** `kCGSSessionSecureInputPID` named a different process (Chrome) than the one that held it. Use the pid only as a hint; the UI must not blame an app by name. |
| Auto-type `ząb€Łódź!` into TextEdit / Chrome / Terminal | **Not run.** macOS ties the Accessibility grant to the process that launched the app. Neither this agent session nor the ad-hoc-signed bundle has the grant, and granting it requires a person in System Settings. See "Pending: you on this Mac" below. |
| Capture exclusion (`NSWindow.sharingType = .none`) | Implemented, not screenshot-verified. Screen Recording permission is also not granted to this session. Best effort per plan Q18: macOS 15+ ScreenCaptureKit may ignore it. |
| Sensitive copy (`org.nspasteboard.ConcealedType` + `TransientType`, auto-clear only while our value is still on the clipboard) | Implemented; manual check pending. |

## Pending: you on this Mac (about 5 minutes, no Apple account needed)

1. `npm run build:debug`, then open
   `target/debug/bundle/macos/MurmurVault Dev.app`.
2. Click **Request Accessibility**. In *System Settings → Privacy & Security →
   Accessibility*, turn on **MurmurVault Dev**, then click **Refresh**:
   "Accessibility / input" should say *granted*. (After every rebuild, remove
   the entry and add it again: the ad-hoc signature changes with each build.)
3. Make sure the input source is **Polish Pro**.
4. Put the caret in each of these, press **⌃⌘A**, and record what appears:
   - TextEdit (new document)
   - a Chrome or Safari text field
   - Terminal
5. In Terminal, turn on *Terminal → Secure Keyboard Entry* and press ⌃⌘A
   again. Expected: nothing is typed, and a `SECURE_INPUT` result appears.
6. Click **Copy test text as sensitive**, paste it once, and confirm the
   clipboard is empty after 30 s. If you use a clipboard manager, check that
   it ignored the entry.
7. Click **Copy all as JSON** and paste the result back.

## Pending: Apple Developer approval

- `ASAuthorizationPlatformPublicKeyCredentialProvider` + PRF from Rust
  (objc2). This needs the associated domain `webcredentials:murmurvault.com`
  and a Developer ID provisioning profile. Matrix to cover:
  - iCloud Keychain
  - phone via QR / hybrid
  - security key
  - Google Password Manager-only passkeys (record whether they show up)
- Secure Enclave key wrap/unwrap (`biometryCurrentSet`, ThisDeviceOnly). This
  needs a keychain access group, which needs a real team id.
- A Developer ID-signed, notarized and stapled DMG, plus an updater round
  trip: a CI release job in the gated `release` environment publishes
  `latest.json` and the `.sig` to GitHub Releases, and v0.1.0 updates itself
  to v0.1.1.
- Auto-type with a stable signature. Once Developer ID signing exists, the
  Accessibility grant should survive rebuilds.

## Pending: Windows run ([checklist](m0-windows-checklist.md))

On Win11 and on Win10 22H2:

- Hotkeys Ctrl+Win+A and Ctrl+Win+K register and fire, and don't trigger any
  OS action.
- SendInput `ząb€Łódź!` into Notepad, a browser and Windows Terminal. Also
  check the modifier wait, `FOREGROUND_CHANGED`, `ELEVATED` (UIPI) and
  layout independence.
- Clipboard: excluded from Win+V history and cloud sync; auto-clear works.
- `WDA_EXCLUDEFROMCAPTURE` turns the window black in screenshots.
- webauthn.dll PRF against a browser reference fingerprint:
  - Win11: Hello, hybrid, security key
  - Win10: security key only (expected per Q21)
  - Both salt modes: PRF-hashed by Windows, and raw hmac-secret with
    `WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG`
- Windows Hello `KeyCredentialManager` signature determinism across a
  second sign, an app restart and a reboot.
- MSIX through `winapp`: dev cert with the Store Publisher, install, launch,
  then repeat the probes in the packaged app; also build the unsigned Store
  variant.
- The Partner Center test upload of the unsigned MSIX is not part of this
  pass. Do it when you're ready; the package is ready for it.

The Windows code compiles and passes clippy, but **it has never run.** Expect
small fixes after the first Windows pass. Specifically:

- the webauthn options-version fallback (v7 → v6)
- whether the Hello prompt appears in front of the app
- `.join()` on WinRT async calls from a Tauri worker thread

## Changes to the plan

These are suggestions; the Windows and Apple results may add more.

1. **Secure Input attribution (Q12):** surface "Secure Input is on in
   another app" without naming the app. The reported pid is not reliable.
2. **macOS development signing (P/M2):** ad-hoc builds lose the Accessibility
   grant on every rebuild. Sign dev builds with the Developer ID (or an Apple
   Development cert) once you have it, so auto-type testing isn't a
   re-grant loop. Also note that `tauri dev` launched from a terminal
   attributes the grant to the terminal app.
3. **Quick unlock KDF (Q14):** the plan says HKDF(signature). The core crate
   deliberately has no HKDF today: PRF uses libsodium `crypto_kdf`, as on the
   web. Pick one in M1. Since this wrap key is desktop-only, HKDF-SHA256 is
   fine, but it is a new primitive and needs its own test vectors.
4. **Memory hygiene (Q18):** the zeroize gaps inside RustCrypto/dalek (some
   internal hash state and stack temporaries) are accepted. M1 adds
   `mlock`/`VirtualLock` and disables core dumps as planned.
5. **Unknown record fields:** the core currently drops unknown JSON keys. M3
   writes must preserve them, which is also a precondition for plan §4 v1.1.

## Where things are

- **PR #1** `spike/m0-crypto` → `main`: crypto core, golden vectors, CI.
- **PR #2** `spike/m0` → `spike/m0-crypto` (stacked):
  - the app shell, input crate and platform probes
  - CI bundle jobs
  - the MSIX manifest
  - these docs
