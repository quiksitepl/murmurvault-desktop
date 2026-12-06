import { invoke } from "@tauri-apps/api/core";
import type { VaultRef } from "./vaults";

/** One field of an entry (src-tauri entries.rs `FieldView`). */
export type EntryField = {
  key: string;
  /** Masked like on the web: the value arrives only on an explicit reveal. */
  secret: boolean;
  empty: boolean;
  /** Unmasked fields only. */
  value: string | null;
};

export type Entry = {
  id: number;
  tier: "soft" | "top";
  type: string;
  name: string;
  /** The revision (row `updatedAt`) these fields belong to. */
  updatedAt: string | null;
  /** Empty for a top entry: its values stay sealed. */
  fields: EntryField[];
};

export type Copied = { clearAfterSecs: number };

/**
 * Every read names the revision (`updatedAt`) the view shows; a row changed
 * since (synced edit) rejects with `E_CHANGED`, so nothing from another
 * revision is shown or copied under this one.
 */
export const vaultEntry = (vault: VaultRef, id: number, revision: string | null) =>
  invoke<Entry>("vault_entry", { vault, id, revision });
/** Explicit reveal of one secret field, for display only. */
export const vaultEntryReveal = (vault: VaultRef, id: number, revision: string | null, field: string) =>
  invoke<string>("vault_entry_reveal", { vault, id, revision, field });
/** Copy a field as sensitive: Rust decrypts and writes the clipboard; the value never comes here. */
export const vaultEntryCopy = (vault: VaultRef, id: number, revision: string | null, field: string) =>
  invoke<Copied>("vault_entry_copy", { vault, id, revision, field });
