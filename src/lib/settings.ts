import { invoke } from "@tauri-apps/api/core";
import { ref } from "vue";
import type { Locale } from "./i18n";

/** Settings kept on this computer (src-tauri settings.rs, plan Q16, Q23). */

/** Launch at login as the OS has it. */
export type LaunchAtLogin =
  | "off"
  | "on"
  /** macOS: waiting for the person in System Settings → Login Items. */
  | "needsApproval"
  /** Windows: turned off in Task Manager (or by policy); only there can it come back. */
  | "blocked"
  /** Not on this build (Windows without the MSIX package). */
  | "unsupported";

export type Settings = {
  /** How long a copied value stays on the clipboard; 0: until replaced or its vault locks. */
  clipboardClearSecs: number;
  clipboardChoices: number[];
  /** The language picked here; null follows the account's, else the OS's. */
  locale: Locale | null;
  /** The language picked here hasn't reached the account yet (it is sent again). */
  localeUnsynced: boolean;
  launchAtLogin: LaunchAtLogin;
  /** The windows are hidden from screenshots and screen sharing (on by default). */
  captureExclusion: boolean;
  /** `captureExclusion` didn't take on every window (Settings says so). */
  captureExclusionFailed: boolean;
  /** Crash reports (error codes only) go to the developer (off by default). */
  crashReports: boolean;
  /** What is stored differs from `crashReports` (an opt-out that couldn't be saved). */
  crashReportsUnsaved: boolean;
};

/** The language picked in Settings on this computer (it wins over the account's); null: none. */
export const pickedLocale = ref<Locale | null>(null);

export const settingsGet = () => invoke<Settings>("settings_get");
export const settingsSetClipboard = (secs: number) => invoke<void>("settings_set_clipboard", { secs });
export const settingsSetLaunchAtLogin = (on: boolean) => invoke<LaunchAtLogin>("settings_set_launch_at_login", { on });
export const settingsOpenLoginItems = () => invoke<void>("settings_open_login_items");
export const settingsSetCaptureExclusion = (on: boolean) => invoke<void>("settings_set_capture_exclusion", { on });
/** Whether it was stored: false only for an opt-out that holds for this run but couldn't be saved. */
export const settingsSetCrashReports = (on: boolean) => invoke<boolean>("settings_set_crash_reports", { on });
/** Keep `locale` here and store it as the account's; `synced: false` when only kept here for now. */
export const accountSetLocale = (locale: Locale) => invoke<{ synced: boolean }>("account_set_locale", { locale });
