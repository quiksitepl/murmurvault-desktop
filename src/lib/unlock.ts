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
export const vaultLock = (vault: VaultRef) => invoke<void>("vault_lock", { vault });
export const vaultLockAll = () => invoke<void>("vault_lock_all");
/** Activity in an open vault; call throttled. */
export const vaultTouch = (vault: VaultRef) => invoke<void>("vault_touch", { vault });
export const vaultsUnlocked = () => invoke<VaultRef[]>("vaults_unlocked");
/** Decrypted list of an unlocked vault; `E_LOCKED` when locked. */
export const vaultItems = (vault: VaultRef) => invoke<VaultItems>("vault_items", { vault });
/** Search every unlocked vault (name, username, URL host). */
export const vaultSearch = (query: string, limit?: number) =>
  invoke<SearchHit[]>("vault_search", { query, limit: limit ?? null });

export const onKeyringChanged = (cb: (change: KeyringChange) => void): Promise<UnlistenFn> =>
  listen<KeyringChange>("keyring-changed", (e) => cb(e.payload));

export const sameVault = (a: VaultRef, b: VaultRef) => a.kind === b.kind && a.id === b.id;
