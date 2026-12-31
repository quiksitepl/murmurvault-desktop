import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type { VaultRef } from "./vaults";

export type LockReason =
  | "manual"
  | "idle"
  | "screenLocked"
  | "sleep"
  | "sessionSwitch"
  | "quit"
  | "signedOut"
  | "keyChanged"
  | "removed"
  | "restricted"
  | "lockWatchStopped";

export type KeyringChange =
  { what: "unlocked"; vault: VaultRef } | { what: "locked"; vault: VaultRef; reason: LockReason };

/** One list row of an unlocked vault (src-tauri unlock.rs `ItemView`). */
export type Item = {
  id: number;
  uid: string;
  tier: "soft" | "top";
  type: string;
  name: string;
  createdAt: string | null;
  updatedAt: string | null;
  /** Opaque; changes with every change to the encrypted row. */
  revision: string;
};

export type VaultItems = { items: Item[]; skipped: number };
export type SearchHit = { vault: VaultRef; item: Item };

/**
 * Unlock with the vault's passphrase (Argon2id runs in Rust). Rejects with
 * `E_PASSPHRASE_INCORRECT`, `E_VERIFIER_MISMATCH`, `E_LOCK_WATCH` (OS lock
 * events not watched yet: Windows, just after sign-in), `E_LOCKED`
 * (superseded by a lock meanwhile)…
 */
export const vaultUnlockPassphrase = (vault: VaultRef, passphrase: string) =>
  invoke<void>("vault_unlock_passphrase", { vault, passphrase });
/**
 * Unlock with a passkey linked to the vault: the OS shows its passkey
 * prompt over the window. Rejects with `E_PASSKEY_CANCELLED`,
 * `E_PRF_UNSUPPORTED`, `E_PASSKEY_NOT_LINKED`, `E_BUSY` (another prompt is
 * open)…
 */
export const vaultUnlockPasskey = (vault: VaultRef) => invoke<void>("vault_unlock_passkey", { vault });

/** The quick-unlock method this OS has. */
export type QuickMethod = "touchId" | "windowsHello";
export type QuickStatus = {
  method: QuickMethod | null;
  /** Usable now (biometry set up, signed build). */
  available: boolean;
  /** Vaults with quick unlock on this computer. */
  enrolled: VaultRef[];
};

/** What quick unlock can do here, and for which vaults it is on. */
export const quickUnlockStatus = () => invoke<QuickStatus>("quick_unlock_status");
/**
 * Unlock with Touch ID / Windows Hello. `prompt` is the OS prompt's text
 * (macOS). Rejects with `E_QUICK_CANCELLED`, `E_QUICK_INVALIDATED` and
 * `E_QUICK_STALE` (both turn it off for the vault)… `opening`: the palette starts it by itself at
 * that opening; refused (`E_SUPERSEDED`) without its focus or a second time.
 */
export const vaultUnlockQuick = (vault: VaultRef, prompt: string, opening: number | null = null) =>
  invoke<void>("vault_unlock_quick", { vault, prompt, opening });
/** Turn quick unlock on for an unlocked vault (the OS prompts). */
export const quickUnlockEnable = (vault: VaultRef, prompt: string) =>
  invoke<void>("vault_quick_unlock_enable", { vault, prompt });
/** Turn quick unlock off for a vault on this computer (no prompt). */
export const quickUnlockDisable = (vault: VaultRef) => invoke<void>("vault_quick_unlock_disable", { vault });

export type RecallStatus = {
  enabled: boolean;
  /** Ask now: on, unlocked, and 30 days since the passphrase was last typed. */
  due: boolean;
};
/** The optional 30-day passphrase check of a vault (src-tauri recall.rs). */
export const recallStatus = (vault: VaultRef) => invoke<RecallStatus>("vault_recall_status", { vault });
/** Rejects with `E_PASSPHRASE_INCORRECT` when it doesn't open the (unlocked) vault. */
export const recallCheck = (vault: VaultRef, passphrase: string) =>
  invoke<void>("vault_recall_check", { vault, passphrase });
/** Ask again in 30 days. */
export const recallSnooze = (vault: VaultRef) => invoke<void>("vault_recall_snooze", { vault });
export const recallSetEnabled = (vault: VaultRef, enabled: boolean) =>
  invoke<void>("vault_recall_set_enabled", { vault, enabled });

export const vaultLock = (vault: VaultRef) => invoke<void>("vault_lock", { vault });
export const vaultLockAll = () => invoke<void>("vault_lock_all");
/** Input in the app: activity for every unlocked vault (one past its limit locks). Call throttled. */
export const vaultsTouch = () => invoke<void>("vaults_touch");
export type IdleLeft = { leftMs: number; limitMs: number };
/** How long until an unlocked vault idles out; null when locked. Asking is not activity. */
export const vaultIdleLeft = (vault: VaultRef) => invoke<IdleLeft | null>("vault_idle_left", { vault });
export const vaultsUnlocked = () => invoke<VaultRef[]>("vaults_unlocked");
/** Decrypted list of an unlocked vault; `E_LOCKED` when locked. */
export const vaultItems = (vault: VaultRef) => invoke<VaultItems>("vault_items", { vault });
/** Search every unlocked vault (name, username, URL host). */
export const vaultSearch = (query: string, limit?: number) =>
  invoke<SearchHit[]>("vault_search", { query, limit: limit ?? null });

export const onKeyringChanged = (cb: (change: KeyringChange) => void): Promise<UnlistenFn> =>
  listen<KeyringChange>("keyring-changed", (e) => cb(e.payload));

export const sameVault = (a: VaultRef, b: VaultRef) => a.kind === b.kind && a.id === b.id;
