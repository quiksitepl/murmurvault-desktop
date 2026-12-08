import { invoke } from "@tauri-apps/api/core";
import { errorMessage } from "./errors";
import { t } from "./i18n";
import { isCommandError } from "./session";
import type { VaultRef } from "./vaults";

/**
 * Soft create, edit and delete (src-tauri writes.rs). Rust seals every body with the resident key
 * and sends it; this side only ever holds what the edit form shows (plan Q10). Writes are online
 * only.
 */

/** One field of the edit form, with its value (plaintext: only in the editor). */
export type FormField = { key: string; secret: boolean; value: string };

/** An entry as the edit form shows it (`EditForm` + the unlock it was read under). */
export type EditForm = {
  tier: "soft" | "top";
  type: string;
  name: string;
  /** Every field of the type, in the web's order; empty for a top entry (rename only). */
  fields: FormField[];
  /** The entry's content revision: a save names it (another device's edit meanwhile refuses it). */
  revision: string;
  /** A save from this form happens only under this same unlock. */
  unlock: number;
};

/** What the form sends: the name and every field of the type ('' when empty). */
export type Draft = { name: string; fields: Record<string, string> };

export type Saved = { id: number; synced: boolean };

/** How the person confirms a delete (plan Q15). */
export type Confirm = { method: "quick"; prompt: string } | { method: "passphrase"; passphrase: string };

/** The edit form of an entry at `revision` (`E_CHANGED` if it changed since). */
export const vaultEntryEditForm = (vault: VaultRef, id: number, revision: string) =>
  invoke<EditForm>("vault_entry_edit_form", { vault, id, revision });
/** A new entry's uid: asked once per form and resent with every attempt, so nothing saves twice. */
export const vaultEntryNewUid = () => invoke<string>("vault_entry_new_uid");
/** `top`: a top entry (a passkey prompt seals its value; `TopStatus.canCreate` says when it is offered). */
export const vaultEntryCreate = (vault: VaultRef, uid: string, kind: string, draft: Draft, top = false) =>
  invoke<Saved>("vault_entry_create", { vault, uid, kind, top, draft });
/** Save an edit form read at content `revision` (`EditForm.revision`) under `unlock`. */
export const vaultEntryUpdate = (vault: VaultRef, id: number, revision: string, unlock: number, draft: Draft) =>
  invoke<Saved>("vault_entry_update", { vault, id, revision, unlock, draft });
/** Delete an entry shown at `revision`, once the person confirmed it. */
export const vaultEntryDelete = (vault: VaultRef, id: number, revision: string, confirm: Confirm) =>
  invoke<Saved>("vault_entry_delete", { vault, id, revision, confirm });

/** The web's field labels (secretTypes.ts). Literal keys: the dictionary test finds them. */
export const fieldLabel = (key: string) => {
  switch (key) {
    case "value":
      return t("Key");
    case "username":
      return t("Username");
    case "password":
      return t("Password");
    case "url":
      return t("URL");
    case "notes":
      return t("Notes");
    case "codes":
      return t("Codes (one per line)");
    case "body":
      return t("Note");
    default:
      return key;
  }
};

/** Fields the web edits in a text area. */
export const multilineField = (key: string) => ["value", "notes", "codes", "body"].includes(key);

/** The fields of each type, in the web's order (`index::fields_of` in Rust). */
export const TYPE_FIELDS: Record<string, { key: string; secret: boolean }[]> = {
  api_key: [
    { key: "value", secret: true },
    { key: "notes", secret: false },
  ],
  login: [
    { key: "username", secret: false },
    { key: "password", secret: true },
    { key: "url", secret: false },
    { key: "notes", secret: false },
  ],
  recovery_codes: [{ key: "codes", secret: true }],
  secure_note: [{ key: "body", secret: true }],
};

/**
 * Text for a failed create, edit or delete, the mobile app's wording. Writes are online only, so
 * being offline gets its own sentence.
 */
export const writeErrorMessage = (e: unknown): string => {
  const code = isCommandError(e) ? e.code : null;
  // A timeout may have landed: retrying is safe (same uid, edit and delete repeat cleanly).
  if (code === "E_TIMEOUT") return t("murmurvault did not answer in time. Try again; nothing is saved twice.");
  if (code === "E_NETWORK" || code === "E_TLS")
    return t("You are offline. Saving and deleting need a connection. Try again when you are online.");
  if (code === "E_RATE_LIMITED") return t("Too many changes in a short time. Wait a minute and try again.");
  if (code === "E_NOT_FOUND") return t("This secret was deleted on another device.");
  if (code === "E_CHANGED") return t("This entry changed since you opened it. Close it and try again.");
  // The server's own words for what it refused (localized by the request's language).
  if (code === "E_VALIDATION" && isCommandError(e) && e.status === 422 && e.message) return e.message;
  return errorMessage(e) ?? t("Something went wrong. Try again.");
};
