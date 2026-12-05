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
  - Each command needs its own permission (`build.rs`).
  - **Probe commands are not in release builds.** Typing, sensitive
    clipboard, capture exclusion and the WebAuthn/Hello probes only exist
    with the `probe` cargo feature, and only the `probe` capability grants
    them. `tauri.dev.conf.json` (`npm run dev`, `build:debug`, the CI debug
    bundles) enables both; the base and release configs enable neither. A
    Rust test fails if the release capability set ever gains a probe
    permission. Release builds keep only status, chord validation, the
    crypto self-test and the Accessibility prompt.
  - The release build has no devtools (the Tauri `devtools` feature is off).
- **Updater:** `tauri-plugin-updater` is configured on macOS only, with the
  pubkey from plan §6 and the endpoint
  `https://github.com/quiksitepl/murmurvault-desktop/releases/latest/download/latest.json`.
  `build:release` sets `createUpdaterArtifacts`. Windows updates go through
  the Store.
- **CI:** rustfmt, clippy `-D warnings` (with and without the `probe`
  feature), `cargo test` on macOS and Windows,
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
| Chord validator | Unit-tested. It rejects Ctrl+Alt (AltGr) and any F12 chord (reserved for debuggers) on Windows; bare ⌥ / ⇧⌥ on macOS, F-keys included; modifier-less chords; and the listed OS-reserved chords. |
| Accessibility check | Works. It correctly reports **not granted**, and auto-type refuses with `NOT_PERMITTED` instead of typing nothing silently. Re-verified after the review fixes through the scheduled probe run (`MURMURVAULT_PROBE_AUTOTYPE_MS`). |
| Secure Input detection | Works. A helper that turned on `EnableSecureEventInput` flipped `secure_input` to true, then false. **Caveat:** `kCGSSessionSecureInputPID` named a different process (Chrome) than the one that held it. Use the pid only as a hint; the UI must not blame an app by name. |
| Auto-type `ząb€Łódź!` into TextEdit / Chrome / Terminal | **Not run.** macOS ties the Accessibility grant to the process that launched the app. Neither this agent session nor the ad-hoc-signed bundle has the grant, and granting it requires a person in System Settings. See "Pending: you on this Mac" below. |
| Capture exclusion (`NSWindow.sharingType = .none`) | Implemented, not screenshot-verified. Screen Recording permission is also not granted to this session. Best effort per plan Q18: macOS 15+ ScreenCaptureKit may ignore it. |
| Sensitive copy (one pasteboard item carrying the text plus `org.nspasteboard.ConcealedType` and `TransientType`, current host only, auto-clear only while the change count is still ours) | Implemented; manual check pending. The item is built before the pasteboard is touched; the change count that expiry and error cleanup compare against is the one `prepareForNewContentsWithOptions` returns when we take ownership (checked: `writeObjects` does not bump it). The final compare → clear stays best effort: NSPasteboard has no atomic compare-and-clear. |

## Auto-type safety model (after the PR #2 review)

- **Capture.** When the hotkey fires, the app captures, before it writes
  the probe log or emits anything to the webview:
  - the focused app (pid)
  - its top-level window
  - the **focused control/element**: `AXFocusedUIElement` on macOS,
    `GetGUIThreadInfo().hwndFocus` on Windows

  A missing window or element refuses the run (`NO_FOCUSED_ELEMENT` /
  `NO_FOREGROUND`); it is never treated as a match.

  On macOS, capture is a snapshot, then `AXManualAccessibility` (so
  Chromium/Electron build their tree), then two more reads. The snapshot
  must already name a real field: the window itself, `AXWebArea`,
  `AXApplication` or an unreadable role count as no field
  (`NO_FOCUSED_ELEMENT`). If the request just built the tree, the capture is
  refused with `ACCESSIBILITY_NOT_READY` and the person presses the hotkey
  again: Electron builds its tree after a delay and can expose a stable
  placeholder meanwhile, so a field seen after the request is not proof it
  is the one the hotkey was pressed in. Otherwise the capture is refused
  (`ABORTED`, 0 events) if the app, window or field changed, or if the
  second and third reads differ. Further checks at capture:
  - macOS: Accessibility trust and Secure Input
  - Windows: integrity levels. An unreadable own level gives
    `INTEGRITY_UNKNOWN`. A target that is higher or unreadable gives
    `ELEVATED` with `target_integrity`.
- **Before every key pair**, including each poll while waiting for the
  modifiers to be released, the app:
  1. builds the key-down/key-up events first, so nothing slow follows the
     checks
  2. reads app, window and element (the slow, synchronous accessibility
     query)
  3. checks macOS trust and Secure Input, and the physical modifiers (except
     during that wait). These are cheap local reads, so Secure Input or a
     modifier that turned on during the focus query is still caught
  4. posts immediately

  **Key-up is never skipped.** A key pair is atomic: key-down and key-up are
  posted back to back with no check in between (one `SendInput` call on
  Windows, two consecutive `CGEventPostToPid` calls on macOS). A guard that
  trips stops the run *before* the next pair, so no key is ever left
  logically held down by our own checks. Limits of that guarantee are in
  the M1 list.

  Any change or failed lookup stops the run with
  `ABORTED { reason, events_posted }`. Reports say "events posted", never
  "typed", because the OS does not confirm delivery.
- **macOS** posts with `CGEventPostToPid` to the captured pid. Even if the
  check races a focus change, keys cannot reach another app.
- **Single flight.** Only one auto-type is running or scheduled at a time,
  including the debug screen's delayed run; the rest get `BUSY`. Worker
  threads use `thread::Builder::spawn`; a spawn failure is reported and
  frees the slot.
- **Unit-tested without an OS:**
  - the comparison rules
  - the guard order (build → focus → hazards → modifiers → post), including
    Secure Input turning on during the focus read
  - the macOS capture rule (changed snapshot aborts, unstable reads abort,
    no field refuses)
  - the modifier wait that keeps checking focus, and abort counts
  - single flight, including across threads
  - capture before logging/emit on the hotkey path, and capture after the
    delay on the worker for delayed runs
- **Window titles** are no longer captured or sent anywhere; only the pid
  is.

### Decisions for M1: what the focus check cannot catch on Windows

`SendInput` cannot be aimed at a window. It goes to whatever has focus when
Windows processes it. There are two distinct problems, with different worst
cases.

**1. The single-dispatch race (worst case: one character).** The check
(`GetForegroundWindow` plus `hwndFocus`) and the post are two calls, so a
focus change in between can deliver the character in flight to the new
focus. The next check sees the change and aborts. The window is kept as
small as possible:

- one check immediately before each single-character `SendInput`
- each character's down and up events in a single atomic `SendInput` call

**2. Field switches inside a shared window handle (worst case: the rest of
the text).** XAML (Win11 Notepad), Chromium and Electron apps draw many
fields, and every browser tab, in one window handle, so `hwndFocus` does not
change when the field or the tab changes. The focus check passes on every
character, so a mouse click into another field **redirects all of the
remaining text** there, not one character. A keyboard switch is caught only
when it uses a modifier (Ctrl+Tab, Shift+Tab): the physical-key guard checks
Shift, Ctrl, Alt and Win, not `VK_TAB`, so a **plain Tab** that moves to the
next Chromium field in the same window handle is not caught either. The
checklist measures this.

M1 decides, for problem 2 (problem 1 is accepted as the floor of
`SendInput`):

- (a) accept and document; refuse long sequences in such apps
- (b) track the UI Automation focused element on Windows for these apps
- (c) for browsers, abort when the captured app is a browser and the
  document changes. Option (c) needs a UIA or AX document id.

**macOS** has neither problem at app level: `CGEventPostToPid` keeps keys in
the captured app, and `AXFocusedUIElement` covers fields inside the window,
Chromium included once `AXManualAccessibility` has built its tree (see the
capture rule above). The residual there is one key pair into another field
of the same app.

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
6. Focus a **password** field in Safari or Chrome and press ⌃⌘A. Browsers
   turn Secure Input on for password fields, so the run is expected to be
   refused with `SECURE_INPUT`. Record what happens: if it is, M2 needs a
   rule for "Secure Input held by the target app itself", because
   `CGEventPostToPid` may still deliver the keys.
7. Field change: set a long test text (about 300 characters, **Use this
   text**), start **Type in 4 s** into TextEdit, then click into another
   document window mid-run. Expected: `ABORTED` / `FOREGROUND_CHANGED`.
   Repeat with two fields of a Safari or Chrome page: click the second
   field mid-run. Expected: `ABORTED` / `FOCUS_CHANGED`. Record how many
   characters got through.
8. Click **Copy test text as sensitive**, paste it once, and confirm the
   clipboard is empty after 30 s. If you use a clipboard manager, check that
   it ignored the entry. Copy something else within 30 s and confirm it is
   *not* cleared.
9. Click **Copy all as JSON** and paste the result back.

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
  check:
  - the modifier wait
  - aborts with a `reason` of `FOREGROUND_CHANGED`, `FOCUS_CHANGED` or
    `MODIFIERS_PRESSED`
  - how many characters get past a field change (the residual race)
  - browser tab switching
  - `BUSY`
  - `ELEVATED` (UIPI)
  - layout independence
- Clipboard: excluded from Win+V history and cloud sync; auto-clear works
  and never wipes a later copy.
- `WDA_EXCLUDEFROMCAPTURE` turns the window black in screenshots.
- webauthn.dll PRF against a browser reference fingerprint:
  - Win11: Hello, hybrid, security key
  - Win10: security key only (expected per Q21)
  - Both salt modes: PRF-hashed by Windows, and raw hmac-secret with
    `WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG`
- Windows Hello `KeyCredentialManager` signature determinism across a
  second sign, an app restart and a reboot.
- MSIX through `winapp`: dev cert with the Store Publisher, install, launch,
  then repeat the probes in the packaged app (staged in `msix\dev`); also
  build the unsigned Store variant from the probe-free release exe, staged
  separately in `msix\store` and checked with
  `scripts/check-probe-free.mjs` (the exe carries a build marker; CI checks
  both feature sets).
- The Partner Center test upload of the unsigned MSIX is not part of this
  pass. Do it when you're ready; the package is ready for it.

The Windows code compiles and passes clippy, but **it has never run.** Expect
small fixes after the first Windows pass. Specifically:

- the webauthn options-version fallback (v7 → v6)
- `GetGUIThreadInfo` focus tracking in Windows Terminal and browsers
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

## Deferred to M1 (from the PR #2 review)

- **WebAuthn assertion parsing:**
  - versioned struct access (read only the fields `dwVersion` covers)
  - pointer and length validation on every returned buffer
  - an RAII wrapper around `WebAuthNFreeAssertion`

  It is probe-only code today, so nothing ships with it.
- **Residual auto-type races**, as decided above: the one-character
  `SendInput` race, and the shared-HWND field switch that can redirect the
  rest of the text.
- **Intentional focus transitions in multi-field sequences.** A
  username → `Tab` → password sequence changes the focused element on
  purpose, and today's engine aborts it with `FOCUS_CHANGED` right after the
  `Tab`. The unit test that types `Tab` keeps the fake focus constant, which
  hides this. Before multi-field sequences ship, define which transitions a
  step may cause (e.g. after `Tab`, re-capture the element once, same app
  and window, and require it to be stable) and test them with a fake focus
  that moves.
- **Windows clipboard expiry when the clipboard is locked.** Today a failed
  `OpenClipboard` at expiry skips the clear. Retry briefly (a few attempts
  over a second or so), re-reading and comparing the sequence number on
  every attempt, and only then give up.
- **Qualify the key-pair guarantee.** "Key-up always follows key-down"
  holds for our checks only:
  - macOS: the two `CGEventPostToPid` calls are separate posts, so the
    target's input state (focus, Secure Input, the frontmost app) can
    change between key-down and key-up.
  - Windows: `SendInput` can return short. Part of a logical event (for
    example key-down without key-up, or one UTF-16 half of a surrogate
    pair) can then already be in the input stream, while `events_posted`
    counts only completed events. Report a partial event explicitly and
    decide whether to send a compensating key-up.
- **Plain Tab in shared-HWND apps (Windows).** The guard does not look at
  `VK_TAB`, so a plain Tab between Chromium fields in one window handle is
  invisible to it (see problem 2 above). Cover it with the UIA option or
  by treating a physical Tab like a held modifier.
- **Clipboard clear on macOS:** it stays best effort; there is no atomic
  primitive.
- **Secure Input:** decide on the rule for Secure Input held by the target
  app itself (password fields) after the macOS run.

## Where things are

- **PR #1** `spike/m0-crypto` → `main`: crypto core, golden vectors, CI.
  Merged.
- **PR #2** `spike/m0` → `main`:
  - the app shell, input crate and platform probes
  - CI bundle jobs
  - the MSIX manifest
  - these docs
