# Releasing MurmurVault desktop

How a release is built and published (plan Q4, Q8, Q19). Release builds
talk to `murmurvault.com`; the `.dev` variant talks to staging and never
updates itself.

## Where releases go

| Platform | Package | Published to | Updates |
| --- | --- | --- | --- |
| macOS 15+ | Universal DMG, Developer ID signed, notarized and stapled | GitHub Releases | In the app, from `latest.json` on GitHub Releases (`tauri-plugin-updater`) |

The web `/download` page links the DMG.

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

Secrets the macOS job needs. The first step names any that are missing and
stops before building.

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

The certificate's SHA-1 hash is in `src-tauri/tauri.release.conf.json`
(`bundle.macOS.signingIdentity`). When the certificate is renewed, update
the secret and that hash together.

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

The workflow:

1. checks the secrets and that the commit is on `main`;
2. builds the universal app with the version set from the tag (the
   `CFBundleVersion` is the run number);
3. signs it with the Developer ID, notarizes and staples it, and verifies
   the signature, entitlements, notarization, both architectures and the
   absence of probe code;
4. signs, notarizes and staples the DMG;
5. writes `latest.json` and checks the update archive's minisign signature;
6. publishes the GitHub release with the DMG, the update archive, its
   signature and `latest.json`.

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
