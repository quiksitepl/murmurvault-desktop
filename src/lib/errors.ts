import { t } from "./i18n";
import { isCommandError } from "./session";

/**
 * Text per error code, the mobile app's wording (murmurvault-mobile
 * `src/errors/errorMessage.ts` + feature messages) so the dictionaries are
 * shared. Literal keys: the dictionary test finds them.
 */
const MESSAGES: Record<string, () => string> = {
  E_NETWORK: () => t("Could not reach murmurvault. Check your connection and try again."),
  E_TLS: () => t("Could not reach murmurvault. Check your connection and try again."),
  E_TIMEOUT: () => t("murmurvault took too long to answer. Try again."),
  E_SERVER: () => t("murmurvault had a problem. Try again in a moment."),
  E_BAD_RESPONSE: () => t("murmurvault sent an answer the app does not understand. Update the app and try again."),
  E_UNAUTHENTICATED: () => t("This device was signed out. Sign in again."),
  E_SIGNED_OUT: () => t("This device was signed out. Sign in again."),
  E_FORBIDDEN: () => t("You are not allowed to do that."),
  E_NOT_FOUND: () => t("That no longer exists."),
  E_RATE_LIMITED: () => t("Too many attempts. Wait a minute and try again."),
  E_ACCOUNT_PENDING_DELETION: () =>
    t("This account is scheduled for deletion. Cancel the deletion on the web to use it again."),
  E_UPGRADE_REQUIRED: () => t("This version of the app is no longer supported. Update the app."),
  E_AUTH_DENIED: () => t("Sign-in was cancelled in the browser."),
  E_AUTH_INVALID_GRANT: () => t("This sign-in link is invalid or has expired. Start signing in again from the app."),
  E_AUTH_BROWSER: () => t("Could not open the browser to sign in."),
  E_AUTH_TIMEOUT: () => t("Signing in took too long. Start again."),
  E_AUTH_LISTENER: () => t("Could not start signing in on this computer. Try again."),
  E_TOKEN_STORE: () => t("Could not use this computer’s credential store. Try again."),
  E_WIPE: () => t("Could not delete the previous account’s data from this computer. Try again."),
  E_PASSPHRASE_INCORRECT: () => t("Incorrect passphrase or corrupted vault."),
  E_VERIFIER_MISMATCH: () => t("That key does not open this vault."),
  E_LOCKED: () => t("Vault is locked."),
  E_LOCK_WATCH: () => t("Still setting up screen-lock detection. Try again in a moment."),
  E_CRYPTO: () => t("Could not decrypt this data with the vault key."),
  E_TEAM_PENDING: () => t("Your access to this team vault is not confirmed yet."),
  E_NOTHING_TO_COPY: () => t("That field is empty, nothing was copied."),
  E_CLIPBOARD: () => t("Could not copy to the clipboard. Try again."),
  E_CLIPBOARD_CLEARED: () =>
    t("Nothing was copied, and the clipboard was cleared: the entry changed, its vault locked, or the clipboard refused the copy."),
  E_TOP_SECRET: () => t("Reveal this top secret first."),
  E_REVEAL_WINDOW_CLOSED: () => t("The reveal window has expired. Please verify again."),
  E_REVEAL_CODE_INCORRECT: () => t("Incorrect code."),
  E_REVEAL_CODE_EXPIRED: () => t("The code has expired. Request a new one."),
  E_REVEAL_CODE_ATTEMPTS: () => t("Too many attempts. Request a new code."),
  E_REVEAL_IN_PROGRESS: () => t("A reveal request is already in progress. Try again."),
  E_REVEAL_NO_VALUE: () => t("The server did not release a value."),
  E_NO_TOP_KEY_HOLDER: () => t("No linked passkey holds the top key."),
  E_PASSKEY_NO_TOP_KEY: () => t("That passkey does not hold the top key."),
  E_TEAM_TOP_NOT_SHARED: () => t("The owner has not given you top-secret access yet."),
  E_TOP_CREATE_UNSUPPORTED: () => t("Top secrets can't be created here. Create it on the web."),
  E_SAVED_EARLIER: () => t("An earlier try already saved this secret. Close the form to see it."),
  E_SAVED_OTHER_PROTECTION: () =>
    t("An earlier try already saved this secret with the other protection. Close the form to see it."),
  E_URL: () => t("This URL can't be opened. Only http and https addresses open in the browser."),
  E_AUTOTYPE_BUSY: () => t("Auto-type is already running."),
  E_CACHE: () => t("Could not read this computer’s copy of the vault. Sync it and try again."),
  E_VAULT_STATE: () => t("This vault needs attention on the web before it can be opened here."),
  E_BUSY: () => t("Another unlock prompt is already open. Finish or cancel it first."),
  E_PASSKEY_CANCELLED: () => t("The passkey prompt was cancelled or timed out. Try again."),
  E_PASSKEY_NO_CREDENTIAL: () => t("No passkey for murmurvault was found on this computer."),
  E_PASSKEY_UNSUPPORTED: () => t("Passkeys are not available on this computer."),
  E_PASSKEY_FAILED: () => t("The passkey sign-in failed. Try again, or use your passphrase."),
  E_PASSKEY_NONE_LINKED: () => t("No passkey is linked to this vault."),
  E_PASSKEY_NOT_LINKED: () => t("That passkey is not linked to this vault."),
  E_PRF_UNSUPPORTED: () =>
    t(
      "This passkey cannot unlock vaults on this computer: its provider does not support the PRF extension. Use your passphrase.",
    ),
  E_QUICK_CANCELLED: () => t("Quick unlock was cancelled."),
  E_QUICK_LOCKOUT: () => t("Too many failed attempts. Use your passphrase or try again later."),
  E_QUICK_UNAVAILABLE: () => t("Quick unlock is not available on this computer right now."),
  E_QUICK_INVALIDATED: () =>
    t(
      "The fingerprints or the Windows Hello sign-in on this computer changed, so quick unlock was turned off for this vault. Unlock another way and turn it on again.",
    ),
  E_QUICK_NOT_SET_UP: () => t("Quick unlock is not set up for this vault."),
  E_QUICK_STALE: () =>
    t("This vault changed since quick unlock was set up. Unlock another way and turn it on again."),
  E_QUICK_FAILED: () => t("Quick unlock failed. Try again or use your passphrase."),
  E_TEAM_KEYS_CHANGED: () =>
    t("The vault keys or who can access this entry changed. The vault was reloaded; try again."),
  E_TEAM_NOT_ALLOWED: () => t("Your access to this team vault does not allow that."),
  E_TEAM_NO_VAULT_KEY: () => t("Only people with access to the entire vault can do this."),
  E_TEAM_NO_ENTRY_KEY: () => t("You have no key for this entry."),
  E_RECORD_UNSUPPORTED: () => t("This entry has content the app can't edit safely. Edit it on the web."),
  E_TOO_LONG: () => t("This is too long to save. Shorten it."),
  E_NAME_REQUIRED: () => t("Give the secret a name."),
  E_SAVED_OTHER_TYPE: () => t("An earlier try already saved this secret, as another type. Close the form to see it."),
  E_VALIDATION: () => t("The app could not prepare this secret for saving. Nothing was sent."),
  E_CAPTURE_EXCLUSION: () =>
    t("Could not change the screen capture setting on every window. Nothing was changed."),
  E_CRASH_REPORTS: () => t("Could not change the crash report setting. Nothing was changed. Try again."),
  E_UPDATE_CHECK: () => t("Could not check for updates. Check your connection and try again."),
  E_UPDATE_INSTALL: () => t("Could not install the update. Try again."),
  E_UPDATE_BUSY: () => t("The update is already being installed."),
  E_NO_UPDATE: () => t("This update is no longer offered. Check for updates again."),
  E_UPDATE_UNSUPPORTED: () => t("This build doesn't update itself."),
  E_STORE_OPEN: () => t("Could not open the Microsoft Store."),
};

/** Human text for any thrown value; null for a cancelled sign-in. */
export const errorMessage = (e: unknown): string | null => {
  const code = isCommandError(e) ? e.code : null;
  if (code === "E_AUTH_CANCELLED") return null;
  const local = code ? MESSAGES[code] : undefined;
  if (local) return local();
  return t("Something went wrong. Try again.");
};
