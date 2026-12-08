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
  /** The revision (`Item.revision`) these fields belong to. */
  revision: string;
  /** The unlock they were read under (soft and revealed top entries): copies from this view need that same unlock. */
  unlock: number | null;
  /** Empty for a top entry until it is revealed. */
  fields: EntryField[];
  /** A revealed top entry: seconds left until its reveal window closes. */
  revealedFor: number | null;
};

export type Copied = { clearAfterSecs: number };

/**
 * Every read names the revision (`Item.revision`) the view shows; a row changed
 * since (synced edit) rejects with `E_CHANGED`, so nothing from another
 * revision is shown or copied under this one.
 */
export const vaultEntry = (vault: VaultRef, id: number, revision: string) =>
  invoke<Entry>("vault_entry", { vault, id, revision });
/** Explicit reveal of one secret field, for display only. */
/** `unlock` is the entry view's (`Entry.unlock`): Rust refuses the reveal under any other unlock. */
export const vaultEntryReveal = (vault: VaultRef, id: number, revision: string, unlock: number, field: string) =>
  invoke<string>("vault_entry_reveal", { vault, id, revision, unlock, field });
/**
 * In-app V: MurmurVault steps aside and Rust types the entry into the window that was in front
 * before it (a login's `{USERNAME}{TAB}{PASSWORD}{ENTER}`, another type's value). Resolves once
 * the run started; a failure shows in the palette.
 */
export const vaultEntryAutotype = (vault: VaultRef, id: number, revision: string, unlock: number) =>
  invoke<void>("vault_entry_autotype", { vault, id, revision, unlock });
/** In-app U: Rust reads the URL and opens it in the browser (http(s) only, `E_URL` otherwise). */
export const vaultEntryOpenUrl = (vault: VaultRef, id: number, revision: string, unlock: number) =>
  invoke<void>("vault_entry_open_url", { vault, id, revision, unlock });
/** The copy before the latest one in flight, settled or not. */
let copyQueue: Promise<unknown> = Promise.resolve();
let copyAsks = 0;

/**
 * Copy a field as sensitive: Rust decrypts and writes the clipboard; the value never comes here.
 * Copies run one at a time, in click order, across every entry view: the clipboard ends up with
 * the latest click's value. A copy still waiting when a newer one is asked for, or when `wanted`
 * says its view is gone, never runs (`E_SUPERSEDED`). `unlock` is the entry view's
 * (`Entry.unlock`): Rust refuses the copy under any other unlock.
 */
export const vaultEntryCopy = (
  vault: VaultRef,
  id: number,
  revision: string,
  unlock: number,
  field: string,
  wanted: () => boolean = () => true,
): Promise<Copied> => {
  const mine = ++copyAsks;
  const run = copyQueue.then(() => {
    if (mine !== copyAsks || !wanted()) throw { code: "E_SUPERSEDED", status: 0, message: null };
    return invoke<Copied>("vault_entry_copy", { vault, id, revision, unlock, field });
  });
  copyQueue = run.catch(() => undefined);
  return run;
};
