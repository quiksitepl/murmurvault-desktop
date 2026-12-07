import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type { Item } from "./unlock";
import type { VaultRef } from "./vaults";

/** Typed wrappers around the palette commands (src-tauri palette.rs). */

/** Signed out, signed in with nothing unlocked, or searchable. */
export type Standing = "signedOut" | "locked" | "ready";
/** `unlock`: the unlock the hit was found under; a copy from it happens only under that unlock. */
export type PaletteHit = { vault: VaultRef; vaultName: string; unlock: number; item: Item };
export type PaletteResults = { standing: Standing; hits: PaletteHit[] };
/** What a copy takes: the type's secret (password, key, codes, note), or a login's username. */
export type CopyWhat = "secret" | "username";
export type Copied = { clearAfterSecs: number };

/** Whether the palette is open, and its starting query (for a page that loaded after `palette-opened`). */
export const paletteState = () => invoke<{ open: boolean; query: string | null }>("palette_state");
/** Search every unlocked vault; an empty query lists everything (up to a limit). */
export const paletteSearch = (query: string) => invoke<PaletteResults>("palette_search", { query });
/**
 * Copy from a hit as sensitive: Rust decrypts and writes the clipboard, the value never comes
 * here. On success Rust closes the palette and hands focus back to the previous app.
 */
export const paletteCopy = (vault: VaultRef, id: number, revision: string, unlock: number, what: CopyWhat) =>
  invoke<Copied>("palette_copy", { vault, id, revision, unlock, what });
/** Close the palette and hand focus back to the previous app. */
export const paletteHide = () => invoke<void>("palette_hide");
/** Close the palette and show the main window. */
export const paletteOpenMain = () => invoke<void>("palette_open_main");

/** The palette opened (`query`: text to start with, else empty). */
export const onPaletteOpened = (cb: (query: string | null) => void): Promise<UnlistenFn> =>
  listen<{ query: string | null }>("palette-opened", (e) => cb(e.payload?.query ?? null));
/** The palette closed: forget the query and results. */
export const onPaletteClosed = (cb: () => void): Promise<UnlistenFn> => listen("palette-closed", () => cb());

export const isMac = () => /Mac/i.test(navigator.userAgent);
