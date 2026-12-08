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
 * A reveal's or a top create's error. A passkey without PRF can't open top entries here (plan Q6,
 * Q21): said in those words, not as an unlock problem.
 */
export const topErrorMessage = (e: unknown) => {
  if (!isCommandError(e) || e.code !== "E_PRF_UNSUPPORTED") return errorMessage(e);
  // Windows 10 has PRF through security keys only; Windows Hello passkeys need Windows 11 (Q21).
  return navigator.userAgent.includes("Windows")
    ? t(
        "Your passkey could not unlock with PRF on this computer, so top secrets can not be revealed here. Use a security key, Windows 11 or the web.",
      )
    : t("Your passkey could not unlock with PRF on this computer, so top secrets can not be revealed here. Use the web.");
};
