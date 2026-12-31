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

/**
 * Why auto-type could not go on: an auto-type code (`NOT_PERMITTED`, `SECURE_INPUT`, `ABORTED`…)
 * or a command's `E_*` code; for `ABORTED`, why; how many key events had already been sent.
 */
export type Notice = { code: string; reason: string | null; eventsPosted: number | null };
/**
 * What an opening shows. `generation` orders openings and closes: anything older than what the
 * page has already seen is stale. `picker`: auto-type offers only the logins matching the window
 * (Enter types the chosen one into the captured field). `waiting`: auto-type holds the field it
 * was pressed in until a vault is unlocked here. `notice`: why auto-type stopped. `autoPrompt`: a
 * shortcut just opened it: with nothing unlocked, quick unlock may start by itself, once.
 */
export type PaletteView = {
  generation: number;
  query: string | null;
  picker: boolean;
  waiting: boolean;
  notice: Notice | null;
  autoPrompt: boolean;
};
/** Whether the palette is open, and what it shows (for a page that loaded after `palette-opened`). */
export const paletteState = () => invoke<PaletteView & { open: boolean }>("palette_state");
/** Search every unlocked vault; an empty query lists everything (up to a limit). */
export const paletteSearch = (query: string) => invoke<PaletteResults>("palette_search", { query });
/**
 * Copy from a hit as sensitive: Rust decrypts and writes the clipboard, the value never comes
 * here. On success Rust closes the palette and hands focus back to the previous app.
 */
export const paletteCopy = (vault: VaultRef, id: number, revision: string, unlock: number, what: CopyWhat) =>
  invoke<Copied>("palette_copy", { vault, id, revision, unlock, what });
/**
 * Enter: close the palette and type the login's `{USERNAME}{TAB}{PASSWORD}{ENTER}` (in Rust)
 * into auto-type's captured field (picker), or into the field focus goes back to (search). A
 * failure opens the palette again with a notice.
 */
export const paletteAutotype = (vault: VaultRef, id: number, revision: string, unlock: number) =>
  invoke<void>("palette_autotype", { vault, id, revision, unlock });
/** Ask macOS for the Accessibility permission (its prompt leads to System Settings). */
export const requestAccessibility = () => invoke<boolean>("request_accessibility");
/**
 * A vault was unlocked here, at opening `generation`: auto-type waiting for it goes on in Rust
 * (types the one matching login and closes the palette, or reopens it as a picker or a search).
 * Resolves once that is decided; without a waiting auto-type it does nothing.
 */
export const paletteResume = (generation: number) => invoke<void>("palette_resume", { generation });
/** Close the palette and hand focus back to the previous app. */
export const paletteHide = () => invoke<void>("palette_hide");
/** Close the palette and show the main window. */
export const paletteOpenMain = () => invoke<void>("palette_open_main");

/** The palette opened (`query`: text to start with, else empty). */
export const onPaletteOpened = (cb: (view: PaletteView) => void): Promise<UnlistenFn> =>
  listen<PaletteView>("palette-opened", (e) => cb(e.payload));
/** The palette closed: forget the query and results. */
export const onPaletteClosed = (cb: (generation: number) => void): Promise<UnlistenFn> =>
  listen<{ generation: number }>("palette-closed", (e) => cb(e.payload.generation));

export const isMac = () => /Mac/i.test(navigator.userAgent);
