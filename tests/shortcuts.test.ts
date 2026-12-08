import { flushPromises, mount } from "@vue/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { defineComponent, h } from "vue";

const invoke = vi.fn();
const listeners = new Map<string, (e: { payload: unknown }) => void>();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...args: unknown[]) => invoke(...args) }));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (name: string, cb: (e: { payload: unknown }) => void) => {
    listeners.set(name, cb);
    return () => listeners.delete(name);
  }),
}));

import ShortcutsDialog from "../src/components/ShortcutsDialog.vue";
import EntryDetail from "../src/components/EntryDetail.vue";
import type { Entry } from "../src/lib/entries";
import { setLocale } from "../src/lib/i18n";
import {
  type Action,
  type Binding,
  type Chord,
  chordOf,
  editingChord,
  type ShortcutsView,
  useInAppShortcuts,
} from "../src/lib/shortcuts";
import type { Item } from "../src/lib/unlock";

const chord = (key: string, mods: Partial<Chord> = {}): Chord => ({
  ctrl: false,
  alt: false,
  shift: false,
  meta: false,
  key,
  ...mods,
});
const binding = (action: Action, c: Chord, global = false, label = c.key): Binding => ({
  action,
  chord: c,
  label,
  global,
  registered: true,
  isDefault: true,
  error: null,
});
const macView = (): ShortcutsView => ({
  os: "macos",
  bindings: [
    binding("autotype", chord("A", { ctrl: true, meta: true }), true, "⌃⌘A"),
    binding("palette", chord("K", { ctrl: true, meta: true }), true, "⌃⌘K"),
    binding("copyUsername", chord("B", { meta: true }), false, "⌘B"),
    binding("copyPassword", chord("C", { meta: true }), false, "⌘C"),
    binding("typeSelected", chord("V", { meta: true }), false, "⌘V"),
    binding("openUrl", chord("U", { meta: true }), false, "⌘U"),
    binding("copyUrl", chord("U", { meta: true, shift: true }), false, "⇧⌘U"),
    binding("find", chord("F", { meta: true }), false, "⌘F"),
    binding("lock", chord("L", { meta: true }), false, "⌘L"),
  ],
});

const calls = (cmd: string) => invoke.mock.calls.filter(([c]) => c === cmd).map(([, a]) => a);
const key = (init: KeyboardEventInit, target: EventTarget = window) => {
  const e = new KeyboardEvent("keydown", { bubbles: true, cancelable: true, ...init });
  target.dispatchEvent(e);
  return e;
};

beforeEach(() => {
  invoke.mockReset();
  listeners.clear();
  setLocale("en");
  invoke.mockImplementation(async (cmd: string) => (cmd === "shortcuts_get" ? macView() : null));
});
afterEach(() => {
  document.body.innerHTML = "";
});

describe("chords", () => {
  it("come from the physical key, whatever the layout", () => {
    // Polish layout: ⌥A types ą, but the key is still A.
    expect(chordOf(new KeyboardEvent("keydown", { code: "KeyA", key: "ą", altKey: true }))).toEqual(
      chord("A", { alt: true }),
    );
    expect(chordOf(new KeyboardEvent("keydown", { code: "Digit7", key: "&", shiftKey: true }))).toEqual(
      chord("7", { shift: true }),
    );
    expect(chordOf(new KeyboardEvent("keydown", { code: "F5", key: "F5" }))?.key).toBe("F5");
    // A modifier alone is not a chord yet.
    expect(chordOf(new KeyboardEvent("keydown", { code: "MetaLeft", key: "Meta", metaKey: true }))).toBeNull();
  });

  it("leave text editing to text fields and selections", () => {
    const input = document.createElement("input");
    document.body.append(input);
    const inInput = new KeyboardEvent("keydown");
    Object.defineProperty(inInput, "target", { value: input });
    const onPage = new KeyboardEvent("keydown");
    Object.defineProperty(onPage, "target", { value: document.body });
    expect(editingChord(chord("C", { meta: true }), inInput, "macos")).toBe(true);
    expect(editingChord(chord("V", { meta: true }), inInput, "macos")).toBe(true);
    expect(editingChord(chord("Z", { meta: true, shift: true }), inInput, "macos")).toBe(true);
    expect(editingChord(chord("B", { meta: true }), inInput, "macos")).toBe(false);
    expect(editingChord(chord("C", { meta: true }), onPage, "macos")).toBe(false);
    expect(editingChord(chord("C", { ctrl: true }), inInput, "windows")).toBe(true);
    expect(editingChord(chord("C", { ctrl: true }), inInput, "macos")).toBe(false);
    // Moving and deleting by word or line stay the field's.
    expect(editingChord(chord("Backspace", { ctrl: true }), inInput, "windows")).toBe(true);
    expect(editingChord(chord("ArrowLeft", { meta: true, shift: true }), inInput, "macos")).toBe(true);
    // A checkbox is not a text field.
    const box = document.createElement("input");
    box.type = "checkbox";
    const onBox = new KeyboardEvent("keydown");
    Object.defineProperty(onBox, "target", { value: box });
    expect(editingChord(chord("C", { meta: true }), onBox, "macos")).toBe(false);
  });
});

describe("in-app shortcuts", () => {
  const Host = defineComponent({
    props: { seen: { type: Array, required: true } },
    setup(props) {
      useInAppShortcuts((action) => {
        (props.seen as Action[]).push(action);
        return action !== "openUrl";
      });
      return () => h("div", [h("input", { "data-test": "field" })]);
    },
  });

  it("run the bound in-app actions, never the global ones, and follow the settings", async () => {
    const seen: Action[] = [];
    const w = mount(Host, { props: { seen }, attachTo: document.body });
    await flushPromises();
    const e = key({ code: "KeyL", key: "l", metaKey: true });
    expect(seen).toEqual(["lock"]);
    expect(e.defaultPrevented).toBe(true);
    // Not handled: the key is left alone.
    expect(key({ code: "KeyU", key: "u", metaKey: true }).defaultPrevented).toBe(false);
    key({ code: "KeyU", key: "U", metaKey: true, shiftKey: true });
    // Global chords are the OS's.
    key({ code: "KeyK", key: "k", metaKey: true, ctrlKey: true });
    // Paste in a text field stays a paste.
    key({ code: "KeyV", key: "v", metaKey: true }, w.get("[data-test=field]").element);
    expect(seen).toEqual(["lock", "openUrl", "copyUrl"]);
    // Rebound elsewhere: the new chord, not the old one.
    const view = macView();
    view.bindings = view.bindings.map((b) => (b.action === "lock" ? { ...b, chord: chord("J", { meta: true }) } : b));
    listeners.get("shortcuts-changed")?.({ payload: view });
    key({ code: "KeyL", key: "l", metaKey: true });
    key({ code: "KeyJ", key: "j", metaKey: true });
    expect(seen.at(-1)).toBe("lock");
    expect(seen.filter((a) => a === "lock")).toHaveLength(2);
    w.unmount();
    key({ code: "KeyJ", key: "j", metaKey: true });
    expect(seen.filter((a) => a === "lock")).toHaveLength(2);
  });
});

describe("ShortcutsDialog", () => {
  it("records a new chord and shows why one is refused", async () => {
    invoke.mockImplementation(async (cmd: string, args: { action?: Action; chord?: Chord }) => {
      if (cmd === "shortcuts_get") return macView();
      if (cmd === "shortcuts_set") {
        if (args.chord?.alt && !args.chord.meta) throw { code: "E_SHORTCUT_OPTION", status: 0, message: null };
        const view = macView();
        view.bindings = view.bindings.map((b) =>
          b.action === args.action ? { ...b, chord: args.chord!, label: "⌃⌘P" } : b,
        );
        return view;
      }
      return null;
    });
    const w = mount(ShortcutsDialog, { attachTo: document.body, global: { stubs: { teleport: true } } });
    await flushPromises();
    const row = () => w.get("[data-test=shortcut-palette]");
    expect(row().get("[data-test=chord]").text()).toBe("⌃⌘K");
    await row().get("[data-test=change-palette]").trigger("click");
    expect(row().get("[data-test=chord]").text()).toBe("Press keys…");
    // A modifier on its own: still recording.
    key({ code: "ControlLeft", key: "Control", ctrlKey: true });
    expect(calls("shortcuts_set")).toEqual([]);
    key({ code: "KeyP", key: "p", ctrlKey: true, metaKey: true });
    await flushPromises();
    expect(calls("shortcuts_set")).toEqual([{ action: "palette", chord: chord("P", { ctrl: true, meta: true }) }]);
    expect(row().get("[data-test=chord]").text()).toBe("⌃⌘P");

    await row().get("[data-test=change-palette]").trigger("click");
    key({ code: "KeyK", key: "˚", altKey: true });
    await flushPromises();
    expect(row().get("[data-test=shortcut-error]").text()).toContain("Option alone");

    // Not recording: in-app shortcuts don't act behind the dialog.
    const behind = vi.fn();
    window.addEventListener("keydown", behind);
    key({ code: "KeyV", key: "v", metaKey: true });
    expect(behind).not.toHaveBeenCalled();
    window.removeEventListener("keydown", behind);

    // Escape stops recording first, then closes.
    await row().get("[data-test=change-palette]").trigger("click");
    key({ key: "Escape", code: "Escape" });
    await flushPromises();
    expect(w.emitted("close")).toBeUndefined();
    key({ key: "Escape", code: "Escape" });
    expect(w.emitted("close")).toHaveLength(1);
    w.unmount();
  });

  it("says when the OS did not take a global chord, and resets", async () => {
    const view = macView();
    view.bindings[0] = { ...view.bindings[0]!, registered: false, error: "taken" };
    invoke.mockImplementation(async (cmd: string) => (cmd === "shortcuts_get" ? view : macView()));
    const w = mount(ShortcutsDialog, { attachTo: document.body, global: { stubs: { teleport: true } } });
    await flushPromises();
    expect(w.find("[data-test=shortcut-autotype] [data-test=not-registered]").exists()).toBe(true);
    await w.get("[data-test=shortcuts-reset]").trigger("click");
    await flushPromises();
    expect(calls("shortcuts_reset")).toHaveLength(1);
    expect(w.find("[data-test=not-registered]").exists()).toBe(false);
    w.unmount();
  });

  it("says when reset kept a custom global chord, and keeps the app behind it inert", async () => {
    const app = document.createElement("div");
    app.id = "app";
    document.body.appendChild(app);
    const kept = macView();
    kept.bindings[1] = { ...kept.bindings[1]!, label: "⌃⌘J", isDefault: false };
    invoke.mockImplementation(async (cmd: string) => (cmd === "shortcuts_reset" ? kept : macView()));
    const w = mount(ShortcutsDialog, { attachTo: document.body, global: { stubs: { teleport: true } } });
    await flushPromises();
    expect(app.inert).toBe(true);
    await w.get("[data-test=shortcuts-reset]").trigger("click");
    await flushPromises();
    expect(w.get("[data-test=shortcut-palette] [data-test=shortcut-error]").text()).toMatch(/kept/);
    w.unmount();
    expect(app.inert).toBe(false);
    app.remove();
  });
});

describe("EntryDetail shortcuts", () => {
  const vault = { kind: "private" as const, id: 1 };
  const item: Item = {
    id: 7,
    uid: "u7",
    tier: "soft",
    type: "login",
    name: "GitHub",
    createdAt: null,
    updatedAt: null,
    revision: "r1",
  };
  const entry: Entry = {
    id: 7,
    tier: "soft",
    type: "login",
    name: "GitHub",
    revision: "r1",
    unlock: 5,
    revealedFor: null,
    fields: [
      { key: "username", secret: false, empty: false, value: "ada" },
      { key: "password", secret: true, empty: false, value: null },
      { key: "url", secret: false, empty: false, value: "github.com" },
      { key: "notes", secret: false, empty: true, value: null },
    ],
  };

  it("copy, open and type the shown entry in Rust", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_entry") return entry;
      if (cmd === "vault_entry_copy") return { clearAfterSecs: 30 };
      return null;
    });
    const w = mount(EntryDetail, { props: { vault, item, vaultName: "Personal", updated: null } });
    await flushPromises();
    const run = (a: Action) => (w.vm as unknown as { run: (a: Action) => boolean }).run(a);
    // Copies queue and only the latest runs: one at a time here.
    expect(run("copyUsername")).toBe(true);
    await flushPromises();
    expect(run("copyPassword")).toBe(true);
    await flushPromises();
    expect(run("copyUrl")).toBe(true);
    await flushPromises();
    expect(run("openUrl")).toBe(true);
    expect(run("typeSelected")).toBe(true);
    expect(run("find")).toBe(false);
    await flushPromises();
    expect(calls("vault_entry_copy").map((a) => (a as { field: string }).field)).toEqual([
      "username",
      "password",
      "url",
    ]);
    expect(calls("vault_entry_open_url")).toEqual([{ vault, id: 7, revision: "r1", unlock: 5 }]);
    expect(calls("vault_entry_autotype")).toEqual([{ vault, id: 7, revision: "r1", unlock: 5 }]);
    w.unmount();
  });

  it("leave keys alone for missing fields and explain top entries", async () => {
    const bare = { ...entry, fields: entry.fields.map((f) => (f.key === "url" ? { ...f, empty: true } : f)) };
    invoke.mockImplementation(async (cmd: string) => (cmd === "vault_entry" ? bare : null));
    const w = mount(EntryDetail, { props: { vault, item, vaultName: "Personal", updated: null } });
    await flushPromises();
    const run = (a: Action) => (w.vm as unknown as { run: (a: Action) => boolean }).run(a);
    expect(run("openUrl")).toBe(false);
    expect(run("copyUrl")).toBe(false);
    w.unmount();

    const top = { ...item, tier: "top" as const };
    invoke.mockImplementation(async (cmd: string) =>
      cmd === "vault_entry" ? { ...entry, tier: "top", fields: [], unlock: null } : null,
    );
    const t = mount(EntryDetail, { props: { vault, item: top, vaultName: "Personal", updated: null } });
    await flushPromises();
    expect((t.vm as unknown as { run: (a: Action) => boolean }).run("copyPassword")).toBe(true);
    await flushPromises();
    expect(t.get("[data-test=entry-error]").text()).toBe("Reveal this top secret first.");
    expect(calls("vault_entry_copy")).toEqual([]);
    t.unmount();
  });
});
