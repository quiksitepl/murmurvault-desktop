# M0 Windows checklist

These are the parts of the M0 spike that only a real Windows machine can
answer. The code is already written and compiled in CI. This checklist is
what it still needs from you. Run everything on **Windows 11** first, then
repeat the sections marked **[Win10]** on **Windows 10 22H2**. At the end,
paste the filled-in [results template](#results-template) back into the M0
thread.

Time needed: about 45 minutes on Windows 11, plus one reboot. About 20
minutes on Windows 10.

## 0. Get the build

1. Open the latest green CI run on PR #2: GitHub → Actions → CI.
2. Download the **`murmurvault-dev-windows`** artifact and unzip it into its
   own folder. It contains:
   - `murmurvault-desktop.exe`: the bare debug app, used for every probe below.
   - `bundle\nsis\MurmurVault Dev_0.1.0_x64-setup.exe`: the NSIS installer.
     It only shows that the installer builds; you don't need to install it.
3. SmartScreen warns because the build is unsigned, which is expected here.
   Choose *More info → Run anyway*.
4. Start the exe from PowerShell with a probe log, so every result is also
   written to a file:

   ```powershell
   $env:MURMURVAULT_PROBE_REPORT = "$HOME\Desktop\m0-probe.jsonl"
   .\murmurvault-desktop.exe
   ```

   The window is the **M0 probe** debug screen. The header must say
   `· debug · probe`. CI debug builds have the `probe` feature; a release
   build has no probe commands at all. **Copy all as JSON** at the
   bottom copies every result. The `.jsonl` file holds the startup status,
   the crypto self-test, and every hotkey and auto-type event.

You need: Notepad, a browser (Edge or Chrome), Windows Terminal, and the
Polish keyboard layout (*Settings → Time & language → Language & region →
Polish → Keyboard → Polish (Programmers)*). Switch to it with Win+Space
before the typing tests.

## 1. Startup + crypto [Win10]

- [ ] The window opens and the "Environment" card shows data. This proves
      WebView2 and the strict CSP work.
- [ ] **Results** contains `crypto_selftest: { ok: true, summary: "PRF → MK unwrap + 4 soft payloads decrypted" }`.
- [ ] Note the *Integrity level*. A normal user is `2000` (medium); an
      elevated user is `3000`.

## 2. Global hotkeys [Win10]

- [ ] **Global hotkeys** shows `Ctrl+Win+A (autotype): registered` and
      `Ctrl+Win+K (palette): registered`. If either shows FAILED, copy the
      error.
- [ ] Minimise the app and press **Ctrl+Win+K**. The window comes back to
      the front.
- [ ] With focus in Notepad, press **Ctrl+Win+A**. The test string is typed
      (see §3).
- [ ] Check that neither chord also triggers something in Windows itself
      (Quick Settings, Cast, a virtual desktop switch…). Note anything that
      happens.
- [ ] Chord validator. Type each chord into the box, press **Validate
      chord**, and record the result:

  | Chord | Expected |
  |---|---|
  | `Ctrl+Alt+A` | rejected: `ALT_GR` (Ctrl+Alt = AltGr types ą) |
  | `Ctrl+Win+A` | ok |
  | `Win+A` | rejected: `RESERVED` |
  | `Ctrl+Win+D` | rejected: `RESERVED` (new virtual desktop) |
  | `Ctrl+Shift+F9` | ok |
  | `A` | rejected: `NO_MODIFIER` |

## 3. Auto-type (SendInput + KEYEVENTF_UNICODE) [Win10]

The test string is **`ząb€Łódź!`**. Use the Polish (Programmers) layout. For
each target, put the caret in an empty field and press **Ctrl+Win+A**.
Release the keys at your own pace: typing waits for all modifiers to be up.
Alternatively, click **Type in 4 s** and switch to the target. Record exactly
what appears, and the `autotype-result` JSON.

How it works now, so you know what to expect:

- When the hotkey fires (or the 4 s delay ends), the app captures the
  foreground window **and** its focused control. If either is missing, the
  result is `NO_FOCUSED_ELEMENT` and nothing is typed.
- Right before **each** character, it re-reads the window, the focused
  control and the physical modifier keys. Any change stops the run with
  `{ "code": "ABORTED", "reason": "...", "events_posted": N }`. N counts
  keys handed to Windows; Windows doesn't confirm delivery.
- One run at a time. A second request while one is scheduled or running
  returns `BUSY`.
- Window titles are never shown or logged, only the pid.

Checks:

- [ ] Notepad: `ok: true`, `events_posted: 9`.
- [ ] Browser text field (any `<input>`, e.g. a search box).
- [ ] Windows Terminal (PowerShell prompt; don't press Enter).
- [ ] Hold Ctrl+Win for about 2 s after pressing A. Nothing must be typed
      until you release, and the text must not turn into shortcuts. If you
      hold longer than 3 s, the result is `MODIFIERS_HELD` and nothing is
      typed.
- [ ] **Long test text** (needed for the next four checks, so a run lasts a
      few seconds): paste about 300 characters into the test-text box
      (for example `ąćęłńóśźż` repeated) and click **Use this text**.
- [ ] **Window change:** click **Type in 4 s**, focus Notepad, and once
      typing starts, **click** into another window with the mouse (no
      keyboard). Expected: `ABORTED` / `FOREGROUND_CHANGED` with the count
      so far, and nothing in the second window. Record whether any
      character landed there.
- [ ] **Field change, same window:** open a dialog with
      two text fields, e.g. Notepad *Ctrl+H* (Replace). Click **Type in 4 s**,
      click into *Find what*, and once typing starts **click** into *Replace
      with* (or press Tab).
      Expected: `ABORTED` / `FOCUS_CHANGED`, or `MODIFIERS_PRESSED` if a
      modifier was involved, and no further characters in *Replace with*.
      Record how many characters got through before it stopped: in a
      classic Win32 dialog that is the one-character race (see the
      report). Note: Win11's new Notepad and other XAML/Chromium apps host
      several fields in **one** window handle, so a mouse click into the
      other field is **not** detected there and the **rest of the text**
      goes into the new field (the app tracks Win32 focus, not UI
      Automation elements). Try it in Win11 Notepad *and* in a classic
      Win32 dialog with two edit fields (Win10 Notepad's Replace dialog,
      or WordPad/Paint *Find & Replace*), and record for each: the result
      code, and how many characters landed in the second field.
- [ ] **Modifier mid-run:** start a run into
      Notepad. While it types, press and hold **Shift**. Expected:
      `ABORTED` / `MODIFIERS_PRESSED`.
- [ ] **Browser tabs:** type into a browser field and
      switch tabs with **Ctrl+Tab** mid-run. Expected: it aborts on the
      Ctrl modifier. Browser tabs share one window *and* one focused
      control, so a tab switch *without* a modifier (a mouse click on
      another tab) is **not** detectable on Windows. Click another tab
      mid-run and record whether characters land in the other tab.
- [ ] **Single flight:** click **Type in 4 s** twice quickly. The second
      click returns `BUSY`, and only one run happens.
- [ ] **UIPI:** open *Notepad as administrator*, focus it, and press
      Ctrl+Win+A. Expected: nothing is typed and the result is
      `{ "code": "ELEVATED", "target_integrity": 12288 }` (0x3000), or
      `null` if Windows won't let us read it.
- [ ] **Own window:** press Ctrl+Win+A while the probe window itself has
      focus. Expected: `OWN_WINDOW` and nothing typed.
- [ ] Set the test text back to `ząb€Łódź!` (**Use this text**), then repeat
      Notepad with **Polish (214)** and with **English (US)** layouts.
      The output must be identical, because Unicode injection doesn't depend
      on the layout.

## 4. Sensitive clipboard [Win10 where noted]

1. Enable clipboard history (Win+V → *Turn on*). On Win11, also turn on
   *Sync across devices* if you have a Microsoft account signed in.
2. Click **Copy test text as sensitive (clears in 30 s)**. The app writes
   the three exclusion markers first, then the text, all in one
   clipboard session; if anything fails, the clipboard is emptied.

- [ ] Ctrl+V into Notepad pastes `ząb€Łódź!`.
- [ ] **Win+V**: the entry is **not** in clipboard history. [Win10]
- [ ] Not synced to another device or to <https://clipboard.microsoft.com>
      (cloud clipboard), if you can check that.
- [ ] After 30 s, Ctrl+V pastes nothing. [Win10]
- [ ] Copy something else within 30 s. It must **not** be cleared, because
      the auto-clear only removes our own value. It opens the clipboard
      and compares the sequence number before emptying, so a later copy
      is never wiped.

## 5. Capture exclusion (WDA_EXCLUDEFROMCAPTURE) [Win10]

- [ ] Click **Exclude window from capture**, then take a screenshot with
      Win+Shift+S and with PrintScreen. The probe window shows as
      black/empty; other windows are normal.
- [ ] If you have it, a Teams/Zoom/OBS screen share also shows it black.
- [ ] Click **Allow window from capture**. Screenshots show it again.
- Win10 2004+ supports `WDA_EXCLUDEFROMCAPTURE`, so 22H2 should behave the
  same as Win11.

## 6. WebAuthn PRF through webauthn.dll

This proves the app can get the **same PRF output** natively that the web
gets in a browser for the same passkey. The native result is what would
unwrap a vault (plan Q6/Q21).

**6a. Reference value from the browser.** In Edge or Chrome, open
<https://staging.murmurvault.com>, open DevTools (F12) → Console, and paste:

```js
(async () => {
  const b64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const hex8 = async (b) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", b))].slice(0, 8).map((x) => x.toString(16).padStart(2, "0")).join("");
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const cred = await navigator.credentials.get({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)), rpId: location.hostname,
    userVerification: "required", extensions: { prf: { eval: { first: salt } } } } });
  const prf = cred.getClientExtensionResults().prf?.results?.first;
  console.log(JSON.stringify({ prf_salt: b64u(salt), credential_id: cred.id, prf_fingerprint: prf ? await hex8(prf) : "NO PRF" }, null, 2));
})();
```

Choose the authenticator you are testing. The console prints `prf_salt`,
`credential_id` and `prf_fingerprint`. These are a random test salt and a
hash prefix, not secrets.

**6b. Native value.** In the probe app's **Windows: WebAuthn PRF** card:

- rpId: `staging.murmurvault.com`
- PRF salt: the `prf_salt` from 6a
- Credential ids: the `credential_id` from 6a
- Click **webauthn.dll info** first and record the result, then **Run PRF
  assertion (2 taps)**. The app asks twice: once per salt-passing mode.

Expected result: `prf_mode.result.prf_fingerprint` equals the browser's
`prf_fingerprint`. Record `raw_hmac_secret_mode` too; it should match as
well. If either mode fails, copy its `attempts` (HRESULT plus name).

Run the matrix below. Where a cell can't be done (for example, no security
key), write *n/a*.

| Authenticator | Win11 | Win10 22H2 |
|---|---|---|
| Windows Hello passkey (created in the browser *on this PC*, saved to "Windows Hello"/"this device") | ☐ | ☐ (expected: no PRF) |
| Phone via QR / hybrid (iPhone or Android passkey) | ☐ | ☐ (expected: hybrid not offered) |
| FIDO2 security key with hmac-secret (YubiKey 5 etc.) | ☐ | ☐ |

Notes:
- A passkey saved in **Google Password Manager** (Chrome profile) is not
  visible to webauthn.dll, so the native probe will not list it. Record this
  if you see it; it is a finding.
- If you don't have a staging account passkey yet, register one on
  staging first: *Settings → Security → Passkeys*. The snippet works with
  any discoverable credential for that rpId.
- Leave **Credential ids** empty once to see whether Windows offers a
  picker of all discoverable credentials for the rpId.

## 7. Windows Hello signature determinism (quick unlock, plan Q14)

Quick unlock derives the wrap key from a Hello signature over a fixed
challenge. For that to work, the same key signing the same challenge must
give the **same signature every time**, including after a reboot.

In **Windows Hello signature determinism**, keep key name
`murmurvault-m0-probe` and challenge `murmurvault.m0.hello.v1`.

- [ ] **Sign challenge with Hello.** The first run creates the key
      (`created_now: true`). Record `public_key_fingerprint` and
      `signature_fingerprint`.
- [ ] Click it again. `created_now: false` and the **same**
      `signature_fingerprint`.
- [ ] Quit the app, start it again, sign. Same fingerprint.
- [ ] **Reboot Windows**, start the app, sign. Same fingerprint.
- [ ] Change the challenge to `murmurvault.m0.hello.v2` and sign. The
      fingerprint must be **different**, as a sanity check.
- [ ] Note whether the Hello prompt appeared in front of the app or behind it.
- [ ] [Win10] Repeat the first three steps on Windows 10 (PIN or face is fine).

Clean-up (optional): the probe key stays in the Hello container. Removing
the Hello PIN deletes it.

## 8. MSIX via winapp (Win11 is enough; Win10 install is a bonus)

Follow [`msix/README.md`](../msix/README.md) *Local test install* with the
`murmurvault-desktop.exe` from §0.

- [ ] `winapp cert generate` / `cert install` succeed. Note the cert
      subject: it must be `CN=D5920F43-B9F3-441C-96C8-9AC6A051130F`.
- [ ] `winapp pack` produces the `.msix`. Copy any warnings.
- [ ] `Add-AppxPackage` installs it, and **MurmurVault** appears in the
      Start menu with the icon.
- [ ] Launched from Start: the debug screen opens, the crypto self-test is
      ok, and the hotkeys are registered.
- [ ] From the packaged app, repeat §3 (Notepad only), §6 (one
      authenticator) and §7 (one sign). The results should match the
      unpackaged exe, except that Hello keys may be scoped to the package.
      Record whether the §7 fingerprint differs from the unpackaged one.
- [ ] Also build the Store variant with `--no-sign` and keep the file. The
      test upload to Partner Center happens in M4 / with you; don't submit it
      now.
- [ ] [Win10] `Add-AppxPackage` on Windows 10 22H2 and launch it.
- [ ] Remove it: `Get-AppxPackage PatrykImioa.MurmurVault | Remove-AppxPackage`.

## Results template

Copy this block, fill it in, and paste it back. Also attach
`m0-probe.jsonl` and the **Copy all as JSON** output from each OS.

```text
== Machine ==
Win11 build (winver):            Win10 build:
Hello method (PIN/face/finger):
Security key model (if any):
Phone for hybrid (if any):

== 1 Startup ==            Win11: ok/fail     Win10: ok/fail
Integrity level:
== 2 Hotkeys ==
Ctrl+Win+A registered / fires:        Win11:      Win10:
Ctrl+Win+K registered / fires:        Win11:      Win10:
OS side effects of either chord:
Validator table matches (y/n, diffs):
== 3 Auto-type ==          (exact text that appeared)
Notepad:                   Win11:            Win10:
Browser field:             Win11:            Win10:
Windows Terminal:          Win11:            Win10:
Modifier hold OK:          Win11:            Win10:
Modifier hold >3 s -> MODIFIERS_HELD: Win11:   Win10:
Window switch -> ABORTED/FOREGROUND_CHANGED (events_posted): Win11:   Win10:
Field Tab -> ABORTED/FOCUS_CHANGED (chars that got through):  Win11:   Win10:
Shift mid-run -> ABORTED/MODIFIERS_PRESSED: Win11:   Win10:
Browser Ctrl+Tab aborts / mouse tab switch leaks chars?:  Win11:   Win10:
Double "Type in 4 s" -> BUSY:      Win11:   Win10:
Elevated Notepad -> ELEVATED (target_integrity): Win11:   Win10:
Own window -> OWN_WINDOW:           Win11:   Win10:
Layout-independent:                 Win11:   Win10:
== 4 Clipboard ==
Not in Win+V history:      Win11:            Win10:
Cloud clipboard excluded:  Win11:
Cleared after 30 s:        Win11:            Win10:
Foreign copy not cleared:  Win11:            Win10:
== 5 Capture exclusion ==
Black in Win+Shift+S / PrtSc:  Win11:        Win10:
Screen share (app):
== 6 PRF ==  (browser fp / prf_mode fp / raw mode fp / errors)
webauthn_info api_version:  Win11:           Win10:
Hello passkey:     Win11:                    Win10:
Hybrid/phone:      Win11:                    Win10:
Security key:      Win11:                    Win10:
GPM passkey visible natively? :
== 7 Hello determinism ==
public_key_fingerprint:
sig fp run1 / run2 / restart / reboot:
v2 challenge differs (y/n):
Win10 run1 / run2 / restart:
Prompt in front of app (y/n):
== 8 MSIX ==
cert subject:
pack warnings:
installed + launches (Win11 / Win10):
packaged: autotype / PRF / Hello fp (same as unpackaged?):
--no-sign msix produced (y/n):
== Anything else odd ==
```
