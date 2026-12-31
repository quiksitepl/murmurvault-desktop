# Release checklist (macOS, Windows 11, Windows 10)

Run this by hand for every stable release, on the packages the release
workflow built (`docs/release.md`): the DMG from the GitHub release, and
the `.msixbundle` artifact. Pre-releases may skip what didn't change.

Test with a staging account where possible. The release build talks to
murmurvault.com, so use a real account that holds only test data.

Copy the list into the release's tracking issue and tick it there. Write
down the build and OS version next to each platform.

| | Machine | OS build | App version |
| --- | --- | --- | --- |
| **mac** | Mac (Apple silicon; Intel too if one is at hand) | macOS 15+ | |
| **w11** | Windows 11 x64 (ARM64 too if one is at hand) | 24H2+ | |
| **w10** | Windows 10 x64 | 22H2 (19045) | |

Tags after each item say where it applies.

## 0. Before tagging

- [ ] `main` is green in CI, including the `MSIX bundle` job.
- [ ] The version is higher than the last stable one, and higher than the
      last MSIX uploaded to Partner Center. For the Store it must be 1.0.0
      or later: the Store refuses an MSIX version that starts with 0, so a
      `0.x` release ships on macOS only.
- [ ] The release environment has every secret `docs/release.md` lists.

## 1. Packages from the release run

- [ ] Both jobs passed and were approved. The run's commit is on `main`.
- [ ] GitHub release: the versioned DMG, `MurmurVault.dmg`,
      `MurmurVault.app.tar.gz`, `.sig`, and `latest.json` with
      `darwin-aarch64` and `darwin-x86_64`. *(mac)*
- [ ] `https://github.com/quiksitepl/murmurvault-desktop/releases/latest/download/latest.json`
      shows the new version, and `…/releases/latest/download/MurmurVault.dmg`
      downloads it (stable only). *(mac)*
- [ ] Sentry → murmurvault-desktop → Debug Files lists this release's two
      dSYMs plus the exe and PDB for x64 and ARM64.
- [ ] The `murmurvault-msix-<version>` artifact is there, not
      `…-sideload-only` (stable 1.0.0 or later; `0.x` and pre-releases get
      `…-sideload-only`). *(w11, w10)*

## 2. Install

- [ ] The DMG opens without a Gatekeeper warning. Dragged to Applications,
      the app starts. `spctl -a -vv /Applications/MurmurVault.app` says
      *Notarized Developer ID*. *(mac)*
- [ ] The MSIX installs: from the Store once it's certified; before that,
      sideloaded with a dev-signed copy (`msix/README.md`). The Start
      menu entry, icon and name are right. *(w11, w10)*
- [ ] On a clean Windows 10 without WebView2, the app either opens, or
      the missing runtime is obvious (no blank window that looks like a
      bug). *(w10)*
- [ ] Settings → Updates shows the right version:
      - mac: "Check for updates" says *You have the latest version*;
      - Windows: *MurmurVault updates through the Microsoft Store*, and
        "Open Microsoft Store" opens the listing.

      *(all)*

## 3. Update path

- [ ] From the previous stable version: the notice offers the new version
      within about a minute of launch. "Install and restart" relaunches
      into the new version with every vault locked, and Gatekeeper is
      still happy. *(mac)*
- [ ] With the update offered, Settings → Updates shows it too. *(mac)*
- [ ] The Store update reaches an installed copy. Check this after
      certification. *(w11, w10)*
- [ ] **426:** set the staging minimum version above the build's
      (web config `mobile.min_version.macos` / `.windows`, env
      `MOBILE_MIN_VERSION_MACOS` / `MOBILE_MIN_VERSION_WINDOWS`), with a
      staging build or a local override. The notice blocks vault use and
      offers the update (mac) or the Store page (Windows). Raise the
      minimum back afterwards. *(all)*

## 4. Sign-in and session

- [ ] Sign in with the browser. The browser tab says to return to the app,
      in the app's language. *(all)*
- [ ] Quit and relaunch: still signed in. The token is in the Keychain
      (mac) or Credential Manager (Windows). *(all)*
- [ ] Sign out. Revoke the device on the web, then sync: the app signs out
      and deletes this computer's copy. *(all)*
- [ ] A second launch doesn't start a second instance. *(all)*

## 5. Unlock and lock

- [ ] Unlock with the passphrase. A wrong one says so. *(all)*
- [ ] Unlock with a passkey (PRF):
      - mac: iCloud Keychain, and a phone via QR;
      - w11: Windows Hello, a phone via QR, a security key;
      - w10: a security key; a Hello-only passkey shows the explicit "no
        PRF" message.

      *(mac, w11, w10)*
- [ ] Quick unlock (Touch ID / Windows Hello): turn it on in Settings, lock,
      unlock with it, then turn it off. *(mac, w11, w10)*
- [ ] Each vault locks after its idle time, and all of them lock on screen
      lock, sleep and Quit. *(all)*
- [ ] Settings → Passphrase reminder lists every vault, on by default. (The
      question itself comes 30 days after the passphrase was last typed; to
      see it, move the computer's clock ahead and unlock with Touch ID or
      Windows Hello.) *(all)*
- [ ] Two vaults unlocked at once; locking one leaves the other open.
      *(all)*
- [ ] Two vaults unlocked, working in one past the other's idle time: both
      stay open. Using only other apps, each locks at its own time, also
      with an entry left open for longer than 5 minutes. *(all)*
- [ ] Edit an entry, type, and wait: "Locking soon" shows about a minute
      before the idle lock. "Stay unlocked" keeps the text. Without it, and
      on screen lock, sleep and Lock, the editor closes and nothing of it
      comes back. *(all)*

## 6. Browse, copy, write

- [ ] The vault list, search and detail match the web. Team vaults show
      their owner. *(all)*
- [ ] Copy the password with Ctrl/⌘+C. It is cleared after the time set in
      Settings. Windows: it's not in Win+V history. *(all)*
- [ ] Create, edit and delete a soft secret. The web shows the changes.
      *(all)*
- [ ] Top secret: reveal with the email code plus the passkey; auto-type a
      top login. *(all)*
- [ ] Offline: unlock, browse and copy work; writes say they need a
      connection. *(all)*

## 7. Auto-type and palette

- [ ] Ctrl+Win+A / ⌃⌘A in a browser login form types the right login. A
      page whose title copies another site gets the picker, not the login.
      *(all)*
- [ ] Polish text (`ząb€Łódź`) types correctly into Notepad or TextEdit, a
      browser and a terminal, under a Polish keyboard layout. *(all)*
- [ ] The palette (Ctrl+Win+K / ⌃⌘K) finds an entry; Enter types it, ⌘/Ctrl+C
      copies it. *(all)*
- [ ] With all vaults locked, the chord asks to unlock first, then types.
      *(all)*
- [ ] With all vaults locked and quick unlock on for exactly one, either
      chord starts Touch ID / Windows Hello by itself, in front of the
      palette. Cancelling leaves the palette usable and doesn't ask again;
      after unlocking from the auto-type chord, the login goes into the
      field the chord was pressed in. *(mac, w11, w10)*
- [ ] An elevated window (Windows) or Secure Input (mac): auto-type
      refuses and says why; nothing is partly typed. *(all)*
- [ ] First run on mac: the Accessibility prompt appears, and auto-type
      works after the grant. *(mac)*
- [ ] A shortcut taken by another app shows the warning. Rebinding works,
      and a chord that types a character (Ctrl+Alt on Windows, ⌥ or ⇧⌥
      alone on mac) is refused. *(all)*

## 8. Privacy and crash reports

- [ ] Screenshots and screen sharing show the windows black or missing.
      Turning the setting off shows them. *(all)*
- [ ] Crash reports are off by default. After opting in, a webview error
      reaches Sentry with only an error code: no names, email or vault
      data. *(all)*
- [ ] A native crash from a release build shows function names and lines
      in Sentry, if one happens during testing. *(any)*

## 9. Shell

- [ ] Closing the window hides it to the tray or menu bar; Quit from there
      quits. *(all)*
- [ ] Launch at login: turn it on, sign out of the OS and back in, and the
      app starts; turn it off. Windows: Task Manager → Startup apps shows
      it. *(all)*
- [ ] Language: English, Polski and Deutsch switch at once, and the web
      account gets the language. *(all)*
- [ ] Light and dark follow the OS. *(all)*

## 10. Store submission (Windows, stable 1.0.0 or later)

- [ ] Upload the `.msixbundle` in Partner Center. The identity and version
      are accepted.
- [ ] Store listings in en-us, pl-pl and de-de from
      `docs/store-listing.md`, screenshots in each, the `runFullTrust`
      justification, the privacy policy URL.
- [ ] Submit. Note the certification result here; once it's live, the
      Store page `ms-windows-store://pdp/?productid=9P5RKQ41XW0K` shows the
      new version.

## 11. After release

- [ ] The web `/download` page links the new DMG and the Store listing.
- [ ] Release notes on the GitHub release say what changed.
- [ ] Anything that failed above has an issue.
