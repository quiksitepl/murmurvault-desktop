import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { errorMessage } from "./errors";
import { t } from "./i18n";
import { isCommandError } from "./session";
import type { VaultRef } from "./vaults";

/**
 * Top entries (src-tauri top.rs): an emailed code opens the vault's reveal window, then each
 * entry is revealed with a passkey. Rust keeps what a reveal opened until the window closes; the
 * entry view (`vault_entry`) shows it like a soft entry meanwhile.
 */
export type TopStatus = {
  /** A passkey linked to the vault holds the top key. */
  holders: boolean;
  /** Team: the owner gave this member top-secret access. */
  shared: boolean;
  /** Seconds left in the reveal window; null when closed. */
  window: number | null;
  /** A new entry may be a top one here. */
  canCreate: boolean;
};

export const vaultTopStatus = (vault: VaultRef) => invoke<TopStatus>("vault_top_status", { vault });
export const vaultRevealCode = (vault: VaultRef) => invoke<void>("vault_reveal_code", { vault });
export const vaultRevealVerify = (vault: VaultRef, code: string) =>
  invoke<{ seconds: number }>("vault_reveal_verify", { vault, code });
export const vaultEntryRevealTop = (vault: VaultRef, id: number, revision: string) =>
  invoke<void>("vault_entry_reveal_top", { vault, id, revision });
export const vaultEntryHideTop = (vault: VaultRef, id: number) => invoke<void>("vault_entry_hide_top", { vault, id });

/** A vault's revealed top values went (its window closed, or auto-type typed one). */
export const onTopRevealChanged = (cb: (vault: VaultRef) => void) =>
  listen<VaultRef>("top-reveal-changed", (e) => cb(e.payload));

/** `m:ss`, like mobile's countdown. */
export const formatCountdown = (seconds: number) => {
  const s = Math.max(0, Math.floor(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
};

/**
 * A passkey without PRF can't open or seal top entries here (plan Q6, Q21): said in those words,
 * not as an unlock problem. Null for any other error.
 */
export const prfMessage = (e: unknown): string | null => {
  if (!isCommandError(e) || e.code !== "E_PRF_UNSUPPORTED") return null;
  // Windows 10 has PRF through security keys only; Windows Hello passkeys need Windows 11 (Q21).
  return navigator.userAgent.includes("Windows")
    ? t(
        "Your passkey does not support PRF on this computer, so top secrets can not be revealed or saved here. Use a security key, Windows 11 or the web.",
      )
    : t("Your passkey does not support PRF on this computer, so top secrets can not be revealed or saved here. Use the web.");
};

/** The top passkey prompt's errors (reveal and create), not in unlock words; null for others. */
export const passkeyMessage = (e: unknown): string | null => {
  const prf = prfMessage(e);
  if (prf) return prf;
  switch (isCommandError(e) ? e.code : null) {
    case "E_PASSKEY_FAILED":
      return t("The passkey prompt failed. Try again.");
    case "E_BUSY":
      return t("Another passkey prompt is already open. Finish or cancel it first.");
  }
  return null;
};

/** A reveal's error, in the reveal's words. */
export const revealErrorMessage = (e: unknown, askingForCode = false): string | null => {
  const passkey = passkeyMessage(e);
  if (passkey) return passkey;
  switch (isCommandError(e) ? e.code : null) {
    // Codes: 3 per 10 minutes for the whole account.
    case "E_RATE_LIMITED":
      if (askingForCode) return t("Too many codes were asked for. Wait a few minutes and try again.");
      break;
    case "E_CHANGED":
      return t("This entry changed. Try again.");
  }
  return errorMessage(e);
};

/** Emailed reveal codes still waiting to be entered, per vault (a code lives 10 minutes). */
const CODE_LIFETIME_MS = 10 * 60 * 1000;
const codesSent = new Map<string, number>();
const vaultKey = (v: VaultRef) => `${v.kind}:${v.id}`;
export const codeSent = (v: VaultRef) => {
  const at = codesSent.get(vaultKey(v));
  return at !== undefined && Date.now() - at < CODE_LIFETIME_MS;
};
export const markCodeSent = (v: VaultRef, sent: boolean) => {
  if (sent) codesSent.set(vaultKey(v), Date.now());
  else codesSent.delete(vaultKey(v));
};
