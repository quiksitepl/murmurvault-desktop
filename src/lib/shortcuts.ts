import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { onBeforeUnmount, onMounted } from "vue";

/** Typed wrappers around the shortcut settings (src-tauri shortcuts.rs, plan Q9). */

export type Action =
  | "autotype"
  | "palette"
  | "copyUsername"
  | "copyPassword"
  | "typeSelected"
  | "openUrl"
  | "copyUrl"
  | "find"
  | "lock";
/** Modifiers plus one key; `meta` is ⌘ on macOS and the Windows key on Windows. */
export type Chord = { ctrl: boolean; alt: boolean; shift: boolean; meta: boolean; key: string };
export type Binding = {
  action: Action;
  chord: Chord;
  /** `⌃⌘A` / `Ctrl+Win+A`. */
  label: string;
  /** Registered with the OS, works in every app. */
  global: boolean;
  /** Global only: the OS accepted it. */
  registered: boolean;
  error: string | null;
  /** The plan's default chord for this action. */
  isDefault: boolean;
};
export type ShortcutsView = { os: "macos" | "windows"; bindings: Binding[] };

export const shortcutsGet = () => invoke<ShortcutsView>("shortcuts_get");
/** Rejects with `E_SHORTCUT_*` when the chord types characters, clashes or the OS refuses it. */
export const shortcutsSet = (action: Action, chord: Chord) => invoke<ShortcutsView>("shortcuts_set", { action, chord });
export const shortcutsReset = () => invoke<ShortcutsView>("shortcuts_reset");
export const onShortcutsChanged = (cb: (view: ShortcutsView) => void): Promise<UnlistenFn> =>
  listen<ShortcutsView>("shortcuts-changed", (e) => cb(e.payload));

const NAMED: Record<string, string> = {
  Space: "Space",
  Tab: "Tab",
  Enter: "Enter",
  Backspace: "Backspace",
  Delete: "Delete",
  Home: "Home",
  End: "End",
  PageUp: "PageUp",
  PageDown: "PageDown",
  ArrowUp: "ArrowUp",
  ArrowDown: "ArrowDown",
  ArrowLeft: "ArrowLeft",
  ArrowRight: "ArrowRight",
};

/**
 * The key of a keydown by its physical position (`e.code`), so a chord means the same key on any
 * layout (a Polish or German keyboard included). `null` for a modifier alone or a key a chord
 * can't use.
 */
export const keyOf = (e: KeyboardEvent): string | null => {
  const code = e.code ?? "";
  const letter = /^Key([A-Z])$/.exec(code);
  if (letter) return letter[1]!;
  const digit = /^Digit([0-9])$/.exec(code);
  if (digit) return digit[1]!;
  if (/^F([1-9]|1[0-9]|2[0-4])$/.test(code)) return code;
  return NAMED[code] ?? null;
};

export const chordOf = (e: KeyboardEvent): Chord | null => {
  const key = keyOf(e);
  if (!key) return null;
  return { ctrl: e.ctrlKey, alt: e.altKey, shift: e.shiftKey, meta: e.metaKey, key };
};

export const sameChord = (a: Chord, b: Chord) =>
  a.key === b.key && a.ctrl === b.ctrl && a.alt === b.alt && a.shift === b.shift && a.meta === b.meta;

const TEXT_INPUTS = ["text", "search", "password", "email", "url", "tel", "number"];

const editable = (target: EventTarget | null) =>
  target instanceof HTMLElement &&
  (target.isContentEditable ||
    target instanceof HTMLTextAreaElement ||
    (target instanceof HTMLInputElement && TEXT_INPUTS.includes(target.type)));

/** With the command modifier these move or delete by word and line in a text field. */
const MOVING = [
  "Backspace",
  "Delete",
  "ArrowLeft",
  "ArrowRight",
  "ArrowUp",
  "ArrowDown",
  "Home",
  "End",
  "PageUp",
  "PageDown",
];

/**
 * Whether `chord` belongs to text editing where the key went: in a text field, the platform's
 * select all / cut / copy / paste / undo / redo stay the field's; with text selected on the page,
 * copy stays the page's.
 */
export const editingChord = (chord: Chord, e: KeyboardEvent, os: ShortcutsView["os"]) => {
  const command = os === "macos" ? chord.meta : chord.ctrl;
  if (!command) return false;
  if (MOVING.includes(chord.key) && editable(e.target)) return true;
  if (chord.alt || (os === "macos" ? chord.ctrl : chord.meta)) return false;
  const editing =
    (["A", "X", "C", "V", "Z", "Y"].includes(chord.key) && (!chord.shift || chord.key === "Z")) ||
    MOVING.includes(chord.key);
  if (editing && editable(e.target)) return true;
  return chord.key === "C" && !chord.shift && (window.getSelection?.()?.toString() ?? "") !== "";
};

/**
 * Run the in-app shortcuts (plan Q9) while the calling component is mounted. `handle` gets each
 * bound in-app action pressed and says whether it did something (then the key is consumed).
 * Bindings follow the settings live.
 */
export const useInAppShortcuts = (handle: (action: Action) => boolean) => {
  let view: ShortcutsView | null = null;
  let alive = true;
  let off: UnlistenFn | null = null;
  const onKeydown = (e: KeyboardEvent) => {
    if (!view || e.isComposing || e.repeat) return;
    const chord = chordOf(e);
    if (!chord) return;
    const binding = view.bindings.find((b) => !b.global && sameChord(b.chord, chord));
    if (!binding || editingChord(chord, e, view.os)) return;
    if (handle(binding.action)) e.preventDefault();
  };
  onMounted(async () => {
    window.addEventListener("keydown", onKeydown);
    const stop = await onShortcutsChanged((v) => (view = v)).catch(() => null);
    if (!alive) return stop?.();
    off = stop;
    const loaded = await shortcutsGet().catch(() => null);
    if (alive && loaded && !view) view = loaded;
  });
  onBeforeUnmount(() => {
    alive = false;
    window.removeEventListener("keydown", onKeydown);
    off?.();
  });
};
