import { errorMessage } from "./errors";
import { t } from "./i18n";
import type { Notice } from "./palette";

/**
 * What the palette says when auto-type stops (`Notice` from src-tauri auto_type.rs). Never names
 * the app holding Secure Input: macOS reports it wrongly at times (docs/m0-report.md).
 */

const MESSAGES: Record<string, () => string> = {
  NOT_PERMITTED: () =>
    t("MurmurVault needs the Accessibility permission to type. Allow it in System Settings, then press the shortcut again."),
  SECURE_INPUT: () =>
    t("An app has secure keyboard entry turned on, so nothing was typed. Leave its password field, or turn off Secure Keyboard Entry in your terminal, and try again."),
  ELEVATED: () => t("That window runs as administrator, so MurmurVault cannot type into it."),
  INTEGRITY_UNKNOWN: () => t("MurmurVault could not check whether it may type into that window."),
  NO_FOREGROUND: () => t("No window is in front to type into."),
  NO_FOCUSED_ELEMENT: () => t("Click into the field to fill, then press the shortcut again."),
  ACCESSIBILITY_NOT_READY: () => t("That app was getting ready for typing. Press the shortcut again."),
  MODIFIERS_HELD: () => t("Nothing was typed because keys were still held down. Let go of them and try again."),
  BUSY: () => t("Auto-type is already running."),
  INJECTION: () => t("The system refused the typed keys."),
  UNSUPPORTED: () => t("Auto-type does not work on this system yet."),
  OWN_WINDOW: () => t("Auto-type fills other apps. Switch to the app to fill, then press the shortcut."),
  NO_MATCH: () => t("No login matches this window. Search for one, then press Enter to type it."),
  URL_UNKNOWN: () =>
    t("MurmurVault couldn't read this page's address. Check that you're on the right site, then choose the login to type."),
  PAGE_CHANGED: () =>
    t("MurmurVault couldn't confirm that the page is still on the site this login matched, so nothing was typed. Press the shortcut again."),
  E_NO_TARGET: () => t("There is no app to type into. Open the palette over the app you want to fill."),
  E_NOTHING_TO_TYPE: () => t("This entry has nothing to type, so nothing was typed."),
  E_MULTILINE: () => t("This value has several lines, so it can't be typed. Copy it instead."),
};

const REASONS: Record<string, () => string> = {
  FOREGROUND_CHANGED: () => t("Auto-type stopped: another window came to the front."),
  FOCUS_CHANGED: () => t("Auto-type stopped: the focus moved to another field."),
  FOCUS_LOOKUP_FAILED: () => t("Auto-type stopped: the focused field could not be checked."),
  MODIFIERS_PRESSED: () => t("Auto-type stopped: a modifier key was pressed."),
  SECURE_INPUT: () => t("Auto-type stopped: secure keyboard entry turned on."),
  PERMISSION_LOST: () => t("Auto-type stopped: the Accessibility permission was removed."),
  CANCELLED: () => t("Auto-type stopped: the vault locked."),
  NOT_TEXT_FIELD: () => t("Auto-type stopped: Tab moved to something that is not a text field."),
  TAB_IGNORED: () => t("Auto-type stopped: Tab did not move to the next field."),
};

export const noticeMessage = (notice: Notice): string => {
  const base =
    notice.code === "ABORTED"
      ? (REASONS[notice.reason ?? ""]?.() ?? t("Auto-type stopped."))
      : (MESSAGES[notice.code]?.() ?? errorMessage({ code: notice.code, status: 0, message: null }) ?? "");
  // Some keys reached the app: never a silent partial type.
  const partial = (notice.eventsPosted ?? 0) > 0 ? ` ${t("Part of the entry may already be typed. Check the field.")}` : "";
  return base + partial;
};

/** The notice comes with a way to fix it in System Settings. */
export const needsPermission = (notice: Notice | null) =>
  notice?.code === "NOT_PERMITTED" || (notice?.code === "ABORTED" && notice.reason === "PERMISSION_LOST");
