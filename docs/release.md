# Releasing MurmurVault desktop

How a release is built and published (plan Q4, Q8, Q19). Release builds
talk to `murmurvault.com`; the `.dev` variant talks to staging and never
updates itself.

## Where releases go

| Platform | Package | Published to | Updates |
| --- | --- | --- | --- |
| macOS 15+ | Universal DMG, Developer ID signed, notarized and stapled | GitHub Releases | In the app, from `latest.json` on GitHub Releases (`tauri-plugin-updater`) |
| Windows 10 22H2+, 11 | Unsigned `.msixbundle` (x64 + ARM64); the Store signs it | Microsoft Store (`9P5RKQ41XW0K`), uploaded by hand in Partner Center | The Store |

The web `/download` page links the DMG and the Store listing. There is no
direct Windows download (plan Q4).

## The `release` environment

The release workflow (`.github/workflows/release.yml`) is the only workflow
that uses the GitHub `release` environment:

- Its required reviewer approves every run.
- It accepts deployments only from `main` and from `v*` tags.
- The workflow also refuses a tag that doesn't point at a commit on `main`.
  That check runs from the tagged commit's own copy of the workflow, so a
  tag on another commit could carry a workflow without it. **Before you
  approve, check that the run's commit is on `main`.**

Pull request workflows never reference this environment.

Secrets the jobs need. The first step of each job names any that are
missing and stops before building.

| Secret | What it is |
| --- | --- |
| `APPLE_CERTIFICATE` | Developer ID Application certificate and key, `.p12`, base64 |
| `APPLE_CERTIFICATE_PASSWORD` | Password of that `.p12` |
| `APPLE_PROVISIONING_PROFILE` | Developer ID provisioning profile for `com.murmurvault.desktop`, base64 |
| `APPLE_API_PRIVATE_KEY` | App Store Connect API key (`AuthKey_….p8`), its text |
| `APPLE_API_KEY` | Key ID of that API key |
| `APPLE_API_ISSUER` | Issuer ID of that API key |
| `APPLE_TEAM_ID` | Apple Developer team ID |
| `TAURI_SIGNING_PRIVATE_KEY` | Minisign private key for update archives (key id `AD0C860D7E446FA0`) |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | Its password |
| `SENTRY_AUTH_TOKEN` | Sentry organization auth token for `murmurvault` (EU, `de.sentry.io`) that may upload debug files to `murmurvault-desktop`. Both jobs |

The macOS job needs all of them; the Windows job needs only
`SENTRY_AUTH_TOKEN`.

The certificate's SHA-1 hash is in `src-tauri/tauri.release.conf.json`
(`bundle.macOS.signingIdentity`). When the certificate is renewed, update
the secret and that hash together.

## Crash symbols

Release binaries are stripped, so a crash report carries only instruction
addresses and the debug id of the app's executable (`crash.rs` sends that
one image, by file name). Sentry turns them into function names and lines
with the symbol files each release uploads, before anything is published:

- macOS: the dSYM of each architecture. The workflow checks that their
  UUIDs are exactly those of the shipped universal binary.
- Windows: each architecture's exe and PDB.

The upload waits for Sentry to process the files (`--wait-for 600`), so a
file Sentry rejects or doesn't finish in time fails the job. Then
`scripts/sentry-symbols.mjs` asks Sentry, for every debug id of the shipped
binaries, for a file with debug information (the line tables), and fails the
job when one is missing.
It doesn't use sentry-cli's `--require-all`: that counts only files the same
upload sent, so a file Sentry already had (a job re-run) would read as
missing.

Both are built with line tables only (`CARGO_PROFILE_RELEASE_DEBUG`).
Reports name the release `murmurvault-desktop@<version>`.

## The updater key

`src-tauri/tauri.conf.json` ships the public half
(`plugins.updater.pubkey`, plan §6). Every installed copy accepts only
archives signed by the matching private key, so:

- Never rotate it casually. A release signed with a new key can't reach
  copies that only know the old one.
- The workflow checks the `.sig` of every update archive against the
  shipped public key before it publishes anything.

Rotating takes a transition release, and time:

1. **The transition release** ships the new public key in
   `tauri.conf.json`, but is signed with the old private key, so that
   installed copies accept it. For this one run:
   - leave the old private key in the `TAURI_SIGNING_PRIVATE_KEY*` secrets;
   - set the `release` environment variable `UPDATER_TRANSITION_PUBKEY` to
     the old public key (same base64 form as in `tauri.conf.json`). The
     signature check then uses it, and the run shows a warning.
   The same change updates the pinned key in the
   `config_carries_the_updater_key_and_feed` test
   (`src-tauri/src/updates.rs`), which fails otherwise.
   Before the first rotation, check with the pinned Tauri CLI that
   `tauri build` signs with a private key that doesn't match the configured
   public key, instead of refusing.
2. **Keep the transition release as the latest one** for as long as
   installed copies may still be on the old key, for months rather than
   days. The feed offers only the newest release, so a copy that skips the
   transition release can't verify anything signed with the new key. Its
   only way forward is installing the DMG by hand; mention that in the
   release notes of the first release signed with the new key.
3. Then delete `UPDATER_TRANSITION_PUBKEY` and put the new private key in
   the secrets. Later releases are signed with it.

Stable and pre-release copies follow separate feeds (below). A stable
transition release doesn't reach copies on the pre-release feed, so if
anyone runs pre-releases, publish a pre-release transition too (signed
with the old key, carrying the new public key) and keep it current on
`feed-prerelease` for the same waiting period before step 3.

## Cutting a release

1. Merge everything into `main`, with CI green.
2. Pick the version: `X.Y.Z` for a stable release, `X.Y.Z-label.N` for a
   pre-release.
3. Either push the tag `vX.Y.Z` on a `main` commit, or run **Release** from
   the Actions tab on `main` with the version (it creates the tag).
4. Approve the `release` environment when GitHub asks.

The workflow runs a macOS job and a Windows job. Approve both.

The macOS job:

1. checks the secrets and that the commit is on `main`;
2. builds the universal app with the version set from the tag (the
   `CFBundleVersion` is the run number);
3. signs it with the Developer ID, notarizes and staples it, and verifies
   the signature, entitlements, notarization, both architectures and the
   absence of probe code;
4. signs, notarizes and staples the DMG;
5. writes `latest.json` and checks the update archive's minisign signature;
6. publishes the GitHub release with the DMG (also as `MurmurVault.dmg`,
   which `releases/latest/download/MurmurVault.dmg` always resolves to for
   the newest stable release, for the web's `/download` page), the update
   archive, its signature and `latest.json`.

The Windows job:

1. builds the release exe for x64 and ARM64 (no installer, no probe code);
2. stages each one with `scripts/msix.mjs`, which:
   - refuses a probe build or an exe of the wrong architecture;
   - refuses a manifest whose identity differs from the Partner Center
     reservation (plan §5);
   - sets the MSIX version to `X.Y.Z.0`;
3. packs both into one unsigned `MurmurVault_<version>.msixbundle` with
   `winapp`, then reads the bundle's manifest back and checks the identity,
   the version and that it holds one package per architecture;
4. uploads it as the workflow artifact `murmurvault-msix-<version>` (kept
   90 days).

The two jobs don't wait for each other. If one fails, the other may still
finish: a GitHub release without a Store bundle, or a bundle for a version
whose release didn't publish. Re-run the failed job from the same run; don't
move or re-push the tag.

### Store submission (by hand)

1. Download the `murmurvault-msix-<version>` artifact from the run.
2. In Partner Center → MurmurVault → a new submission → Packages, upload
   the `.msixbundle`. Partner Center checks the identity and that the
   version is higher than the last one.
3. Update the listing text if it changed, then submit for certification.

Only stable versions from 1.0.0 on go to the Store. For anything else the
artifact is named `…-sideload-only` and the run warns:

- A pre-release maps to the same MSIX version as its stable release
  (`1.2.0-rc.1` and `1.2.0` are both `1.2.0.0`). Uploading it would make
  the Store refuse the real `1.2.0`.
- The Store refuses an MSIX version whose first part is 0, so no `0.x`
  release can go to the Store. The first Store release must be `1.0.0` or
  later.

## Stable and pre-release feeds

- **Stable versions** are normal GitHub releases. The app's feed
  `releases/latest/download/latest.json` follows the newest one.
- **Pre-release versions** are marked as pre-releases, which `releases/latest`
  skips. Their builds read
  `releases/download/feed-prerelease/latest.json` instead, and the workflow
  updates that file. A pre-release build moves to stable only by being
  installed from a stable DMG.

## How the app updates

- **macOS:** Rust checks the feed 30 seconds after start and then every 6
  hours. When a newer version exists, the app offers it in a notice and in
  Settings → Updates. Nothing installs without a click. Installing locks
  every vault, clears a copied value from the clipboard and restarts the
  app.
- **Backstop:** when the server answers 426 `upgrade_required`, the app
  blocks vault use. On macOS it checks the feed at once and offers the
  update; Store builds on Windows link their Store page. Builds that don't
  update themselves say only that the version is no longer supported.

## A bad release

GitHub releases can't be rolled back on installed copies. Publish a fixed
version with a higher number. If the broken release must stop spreading
at once, delete its `latest.json` asset (stable) or re-upload the previous
`latest.json` to `feed-prerelease` (pre-release). Copies that already
updated stay on it until the fix ships.
