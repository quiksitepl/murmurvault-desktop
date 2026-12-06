# M0 spike report

Status as of 2026-12-06. The macOS half is complete, run with the Apple
Developer account (team `M7HMFQSD57`). The Windows checklist run and its
fixes are in PR #4; its results are recorded separately with
[`m0-windows-checklist.md`](m0-windows-checklist.md).

**macOS: GO.** Every macOS risk in the plan was exercised on real hardware and
passed:

- native passkey PRF is **byte-identical** to the browser for the same
  credential and salt;
- Secure Enclave quick unlock gives a stable key across restarts and
  rebuilds, behind Touch ID, through the new HKDF-SHA256 KDF;
- auto-type types exact Unicode into Terminal, TextEdit and Chrome and stops
  on field and window changes with no characters leaking;
- the Accessibility grant survives rebuilds of the signed dev build;
- CI publishes a notarized, stapled, universal DMG, and v0.0.1-m0.1 updated
  itself in place to v0.0.1-m0.2 and relaunched.

**Overall: GO-with-changes.** The crypto core matches the web byte for byte.
The changes are listed [below](#changes-to-the-plan) and in the M1 list. The
verdict turns into NO-GO only if the Windows results show that Win11 native
PRF does not work at all (that would trigger plan Q21's browser-hop
fallback), or that Hello signatures are not deterministic (that would rework
the Windows side of quick unlock from Q14).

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
| Accessibility check | Works. Without the grant it reports **not granted** and auto-type refuses with `NOT_PERMITTED`. With the grant on the Apple Development-signed build it reports granted (see "macOS with the Apple Developer account"). |
| Secure Input detection | Works. A helper that turned on `EnableSecureEventInput` flipped `secure_input` to true, then false. **Caveat:** `kCGSSessionSecureInputPID` named a different process (Chrome) than the one that held it. Use the pid only as a hint; the UI must not blame an app by name. |
| Auto-type `ząb€Łódź!` into TextEdit / Chrome / Terminal | **Pass** on the signed dev build; results in "macOS with the Apple Developer account" below. |
| Capture exclusion (`NSWindow.sharingType = .none`) | Implemented, not screenshot-verified. Screen Recording permission is also not granted to this session. Best effort per plan Q18: macOS 15+ ScreenCaptureKit may ignore it. |
| Sensitive copy (one pasteboard item carrying the text plus `org.nspasteboard.ConcealedType` and `TransientType`, current host only, auto-clear only while the change count is still ours) | Implemented; manual check pending. The item is built before the pasteboard is touched; the change count that expiry and error cleanup compare against is the one `prepareForNewContentsWithOptions` returns when we take ownership (checked: `writeObjects` does not bump it). The final compare → clear stays best effort: NSPasteboard has no atomic compare-and-clear. |

### macOS with the Apple Developer account (PR #3, signed builds)

Run on this Mac (macOS 27, arm64) on 2026-12-05/06, with team `M7HMFQSD57`.

**Signed dev builds.** `npm run build:dev:signed` signs `MurmurVault Dev.app`
with the Apple Development identity (passed by SHA-1, because the "Ł" in the
name breaks codesign's name matching), embeds the dev provisioning profile,
and uses `src-tauri/entitlements/dev.entitlements`:

- hardened runtime
- `com.apple.developer.associated-domains`: `webcredentials:staging.murmurvault.com`
  (plus `?mode=developer`)
- `keychain-access-groups`: `M7HMFQSD57.com.murmurvault.desktop.dev`

The designated requirement is identity-based (bundle id + Apple Development
leaf + Apple anchor), not a cdhash, so it is the same across rebuilds.
`npm run build:release` does the same with the Developer ID identity, its
profile and `release.entitlements` (`webcredentials:murmurvault.com`,
`M7HMFQSD57.com.murmurvault.desktop`).

| Probe | Result |
|---|---|
| Accessibility grant survives rebuilds | **Pass.** Granted once on signed build 2; builds 3 and 4 (new cdhash each, build 4 with new code) start with `permitted: true`. **Caveat:** a System Settings row left over from an ad-hoc build pins that build's cdhash, so turning it on does nothing for signed builds. `tccutil reset Accessibility com.murmurvault.desktop.dev` and a fresh grant fixed it. |
| Auto-type into Terminal | **Pass.** 9 key pairs posted; the bytes read on the tty are exactly `ząb€Łódź!` (`7a c4 85 62 e2 82 ac c5 81 c3 b3 64 c5 ba 21`). |
| Auto-type into TextEdit | **Pass.** 9 key pairs; the saved document is exactly `ząb€Łódź!`. |
| Auto-type into Chrome (`<input>`) | **Pass** after a fix: the field holds exactly `ząb€Łódź!`. See the Chrome note below. |
| Field change mid-run (Chrome, page script moves focus to the second field after 5 characters, 90-character text) | **Pass.** `ABORTED` / `FOCUS_CHANGED`, `events_posted: 5`; the first field holds exactly those 5 characters and **nothing** reached the second field from that run. |
| Window change mid-run (Chrome → TextEdit after ~2 s, 270-character text) | **Pass.** `ABORTED` / `FOREGROUND_CHANGED`, `events_posted: 48`; the Chrome field holds exactly 48 characters, none went to TextEdit. |
| Password field (Chrome `type=password`) | Refused with `SECURE_INPUT` (Chrome holds Secure Input for its own password field). As expected; the M2 rule for this case is open (see M1 list). |
| Secure Input stuck in `loginwindow` | Seen once: `loginwindow` (up 33 days) held Secure Input and blocked every run with `SECURE_INPUT` until the screen was locked and unlocked. The UI should say so in words. |
| Passkey PRF (`ASAuthorizationPlatformPublicKeyCredentialProvider`, rpId `staging.murmurvault.com`, iCloud Keychain) | **Pass, byte-identical to the browser.** Credential `trR_IAl4VV8Mwd-WyTViPLEIKWY`, fixed salt (SHA-256 prefix `3ae4ef16dbdc2b05`): native `prf_fingerprint` `9daa36ab2e22f092` = Safari's for the same credential and salt; 32-byte output; the derived MK KEK fingerprint is `8723c483b90530fa`. Needed the AASA file live on staging **and** on Apple's CDN (`app-site-association.cdn-apple.com`), which lagged the origin by a few hours. |
| Secure Enclave quick unlock | **Pass.** P-256 key in the Secure Enclave (token `com.apple.setoken`), data-protection keychain, access group `M7HMFQSD57.com.murmurvault.desktop.dev`, `WhenUnlockedThisDeviceOnly` + `PrivateKeyUsage` + `BiometryCurrentSet`. ECDH with a fixed peer key, then HKDF-SHA256: the public-key (`23dd005435b60f68`), ECDH-secret (`c7d6997d1a3ab2f4`) and quick-unlock-key (`906097054c6b6054`) fingerprints were identical on 5 runs, across an app restart and two rebuilds. Each run asked for Touch ID (~1.9 s ECDH including the touch). |

**Chrome needed two capture fixes.** On this Chrome (pid unchanged for days)
the system-wide `AXFocusedApplication` returned `kAXErrorNoValue` while
Chrome was frontmost, and Chrome rejects `AXManualAccessibility` as
unsupported (that attribute is Electron's). Capture now:

1. falls back to `NSWorkspace.frontmostApplication` when the system-wide
   attribute has no value;
2. sets `AXEnhancedUserInterface` (what VoiceOver sets) **only when no real
   field was found**. Chrome answers with `kAXErrorNotImplemented` but builds
   its tree; that press returns `ACCESSIBILITY_NOT_READY`, and the next press
   types. Observed: before the fix every press returned `NO_FOREGROUND` or
   `NO_FOCUSED_ELEMENT`; once the diagnostic had set the attribute, the next
   press typed exactly. The new first-press `ACCESSIBILITY_NOT_READY` path
   itself was not re-observed, because Chrome already had its tree on
   (restarting the user's Chrome was out of scope).

Not covered by these runs: phone/hybrid passkeys, Google Password
Manager-only passkeys, capture exclusion screenshots (needs Screen
Recording), the sensitive-clipboard expiry by hand, and Terminal's "Secure
Keyboard Entry" (Chrome's password field covered the Secure Input path).
Security keys: AuthenticationServices on macOS has no PRF input for the
security-key provider, so PRF there is browser-only (hybrid or
security key via the browser).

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

## macOS release pipeline and updater (PR #3)

`.github/workflows/release.yml` runs only on a `v*` tag or a manual
dispatch, in the gated `release` environment (a required reviewer
approves each run). PR workflows never reference it. One job on
`macos-15`:

1. imports the Developer ID certificate into a throwaway keychain (Tauri's
   own `APPLE_CERTIFICATE` import compares the certificate *name* with the
   identity string, so it cannot sign by SHA-1, and the first run failed
   on exactly that), and writes the provisioning profile and the App Store
   Connect API key (`AuthKey.p8`, via `APPLE_API_KEY_PATH`) to the runner's
   temp dir;
2. `tauri build --target universal-apple-darwin` with the release config:
   Developer ID signature by hash, hardened runtime, release entitlements,
   the profile embedded as `Contents/embedded.provisionprofile`,
   notarization through the API key, stapling, the updater `.tar.gz` and
   its minisign `.sig`;
3. verifies the app (codesign, entitlements, `stapler validate`, `spctl`,
   `lipo`, and `check-probe-free.mjs`), signs, notarizes and staples the
   DMG;
4. writes `latest.json` and publishes a GitHub release. Versions with a
   pre-release part are marked pre-release and also update the
   `feed-prerelease` release's `latest.json`, because
   `releases/latest/...` skips pre-releases; the build's updater endpoint is
   set to match.
5. deletes the keychain, the key and the profile, even on failure.

**v0.0.1-m0.1** (run 47639227757, about 45 minutes with a cold cache):
published as a pre-release with `MurmurVault_0.0.1-m0.1_universal.dmg`,
`MurmurVault.app.tar.gz`, its `.sig` and `latest.json`. Checked on this Mac
after download:

- DMG: `stapler validate` OK; `spctl` *accepted, source=Notarized Developer
  ID*; signed by the Developer ID with a secure timestamp.
- Installed from the DMG to `/Applications`: `spctl` *accepted*, stapled,
  `x86_64 arm64`, version `0.0.1-m0.1` (build `2`), bundle id
  `com.murmurvault.desktop`, release entitlements (`webcredentials:murmurvault.com`,
  `M7HMFQSD57.com.murmurvault.desktop`), probe-free marker. It launches.
- `feed-prerelease/latest.json` lists `darwin-aarch64` and `darwin-x86_64`
  pointing at the v0.0.1-m0.1 tarball, with the minisign signature.

**v0.0.1-m0.2** (run 47643415538): published the same way; the pre-release
feed now offers 0.0.1-m0.2.

**Updater round trip: pass.** In the installed v0.0.1-m0.1, **Check for
update** offered 0.0.1-m0.2 and **Install update and relaunch** replaced the
bundle in place and relaunched it (new pid, old one gone). Afterwards
`/Applications/MurmurVault.app` is version `0.0.1-m0.2` (build `3`),
`codesign --verify --deep --strict` passes and satisfies the designated
requirement, `spctl` says *accepted, source=Notarized Developer ID*, the
staple validates, it is still `x86_64 arm64`, and its cdhash
(`466b1e1d…`) equals that of the app in the published
`MurmurVault.app.tar.gz`. The two clicks were the person's: this agent's
process has no Accessibility grant, and release builds have no scripted
update hook by design.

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
2. **macOS development signing (P/M2): done.** `npm run build:dev:signed`
   signs with the Apple Development identity and the grant survives
   rebuilds. Use it for any work that needs Accessibility or passkeys.
   `tauri dev` launched from a terminal still attributes the grant to the
   terminal app, and the first switch from ad-hoc to signed needs a
   `tccutil reset`.
3. **Quick unlock KDF (Q14): settled, HKDF-SHA256.** `core::quick_unlock`
   derives the 32-byte wrap key with HKDF-SHA256 (RFC 5869): salt
   `murmurvault/desktop/quick-unlock/v1`, info
   `mv-qu:v1:{source}:{user_id}:{vault_id}` with source
   `macos-se-ecdh-p256` or `windows-hello-rsa`, secret ≥ 32 bytes. It passes
   RFC 5869 cases 1–3 and 24 vectors from an independent Python generator
   (`crates/core/tests/fixtures/quick-unlock-vectors.json`). The macOS input
   is the Secure Enclave ECDH secret (deterministic, unlike ECDSA); the
   Windows input is the Hello signature, if the Windows run confirms it is
   deterministic.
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
- **Secure Input held by the target itself.** Chrome's own password field
  refuses with `SECURE_INPUT`. Decide whether to allow typing when the
  Secure Input holder is the captured pid (`CGEventPostToPid` targets it
  anyway) or to require the person to use copy instead. The holder pid is
  only a hint (see the table), so this needs a second signal.
- **`AXEnhancedUserInterface` policy.** Capture sets it on an app only when
  no real field was found, and leaves it on (as VoiceOver does). Decide
  whether to reset it after typing, and test the known side effect (window
  animations in some apps) on the apps people use.
- **Plain hotkey UX for `ACCESSIBILITY_NOT_READY`.** The first press in a
  Chromium app returns it by design; the UI must say "press again", or the
  app can retry once by itself after a short wait.

## Where things are

- **PR #1** `spike/m0-crypto` → `main`: crypto core, golden vectors, CI.
  Merged.
- **PR #2** `spike/m0` → `main`: the app shell, input crate and platform
  probes, CI bundle jobs, the MSIX manifest, these docs. Merged.
- **PR #4** `spike/m0-win-fixes` → `main`: fixes from the Windows checklist
  run. Merged.
- **PR #3** `spike/m0-mac` → `main`: macOS signing, passkey PRF and Secure
  Enclave probes, the quick-unlock KDF, the release workflow and updater,
  the Chrome capture fix, and the macOS results above.
