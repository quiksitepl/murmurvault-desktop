import { flushPromises, mount } from "@vue/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
const listeners = new Map<string, (e: { payload: unknown }) => void>();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...args: unknown[]) => invoke(...args) }));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (name: string, cb: (e: { payload: unknown }) => void) => {
    listeners.set(name, cb);
    return () => listeners.delete(name);
  }),
}));

import PaletteApp from "../src/components/PaletteApp.vue";
import { setLocale } from "../src/lib/i18n";
import type { PaletteHit, PaletteResults } from "../src/lib/palette";

const hit = (id: number, name: string, type = "login", tier: "soft" | "top" = "soft"): PaletteHit => ({
  vault: { kind: "private", id: 1 },
  vaultName: "Personal",
  unlock: 4,
  item: { id, uid: `u${id}`, tier, type, name, createdAt: null, updatedAt: null, revision: `r${id}` },
});

let results: PaletteResults;
const calls = (cmd: string) => invoke.mock.calls.filter(([c]) => c === cmd).map(([, a]) => a);
const emit = (name: string, payload: unknown = null) => listeners.get(name)?.({ payload });
const mac = navigator.userAgent;

beforeEach(() => {
  invoke.mockReset();
  listeners.clear();
  setLocale("en");
  results = { standing: "ready", hits: [hit(2, "Zebra"), hit(1, "GitHub"), hit(3, "API", "api_key")] };
  invoke.mockImplementation(async (cmd: string) => {
    switch (cmd) {
      case "palette_search":
        return results;
      case "session_status":
        return { me: { locale: "pl" } };
      case "palette_copy":
        return { clearAfterSecs: 30 };
      default:
        return null;
    }
  });
});
afterEach(() => {
  Object.defineProperty(navigator, "userAgent", { value: mac, configurable: true });
});

const mountOpen = async (query: string | null = null) => {
  const w = mount(PaletteApp, { attachTo: document.body });
  await flushPromises();
  emit("palette-opened", { generation: 1, query });
  await flushPromises();
  return w;
};

const names = (w: ReturnType<typeof mount>) => w.findAll("[data-test=palette-hit]").map((h) => h.text());

describe("PaletteApp", () => {
  it("searches only once opened, sorted by name, and forgets everything when closed", async () => {
    const w = mount(PaletteApp);
    await flushPromises();
    // Hidden at startup: nothing decrypted is asked for.
    expect(calls("palette_search")).toEqual([]);
    emit("palette-opened", { generation: 1, query: null });
    await flushPromises();
    expect(calls("palette_search")).toEqual([{ query: "" }]);
    expect(names(w)[0]).toContain("API");
    expect(names(w)[1]).toContain("GitHub");
    expect(names(w)[2]).toContain("Zebra");
    // The account's language.
    expect(w.text()).toContain("Kopiuj");

    emit("palette-closed", { generation: 2 });
    await flushPromises();
    expect(w.findAll("[data-test=palette-hit]")).toHaveLength(0);
    expect((w.get("[data-test=palette-query]").element as HTMLInputElement).value).toBe("");
    // Events while closed don't search.
    emit("keyring-changed", { what: "locked", vault: { kind: "private", id: 1 } });
    await flushPromises();
    expect(calls("palette_search")).toHaveLength(1);
  });

  it("starts from the query it is opened with and searches as you type", async () => {
    const w = await mountOpen("github.com — Sign in");
    expect(calls("palette_search")).toEqual([{ query: "github.com — Sign in" }]);
    await w.get("[data-test=palette-query]").setValue("  git ");
    await flushPromises();
    expect(calls("palette_search").at(-1)).toEqual({ query: "git" });
    w.unmount();
  });

  it("drops a search answer overtaken by a newer one", async () => {
    let release: (r: PaletteResults) => void = () => {};
    const w = await mountOpen();
    invoke.mockImplementation(async (cmd: string, args: { query?: string }) => {
      if (cmd !== "palette_search") return null;
      if (args.query === "slow") return new Promise((r) => (release = r));
      return { standing: "ready", hits: [hit(9, "Fresh")] };
    });
    await w.get("[data-test=palette-query]").setValue("slow");
    await w.get("[data-test=palette-query]").setValue("fresh");
    await flushPromises();
    release({ standing: "ready", hits: [hit(8, "Stale")] });
    await flushPromises();
    expect(names(w)).toHaveLength(1);
    expect(names(w)[0]).toContain("Fresh");
    w.unmount();
  });

  it("re-searches when vaults lock, sync or the session changes", async () => {
    const w = await mountOpen();
    const before = calls("palette_search").length;
    results = { standing: "locked", hits: [] };
    emit("keyring-changed", { what: "locked", vault: { kind: "private", id: 1 } });
    await flushPromises();
    expect(calls("palette_search").length).toBe(before + 1);
    expect(w.findAll("[data-test=palette-hit]")).toHaveLength(0);
    expect(w.get("[data-test=palette-standing]").text()).toContain("Odblokuj sejf");
    emit("vaults-changed", { what: "lists" });
    emit("session-changed", {});
    await flushPromises();
    expect(calls("palette_search").length).toBe(before + 3);
    await w.get("[data-test=palette-open-main]").trigger("click");
    expect(calls("palette_open_main")).toHaveLength(1);
    w.unmount();
  });

  it("copies the selected hit by what, never by value, with arrows moving the selection", async () => {
    Object.defineProperty(navigator, "userAgent", { value: "Macintosh", configurable: true });
    const w = await mountOpen();
    const root = w.get("[data-test=palette]");
    // API (api_key) first: no username to copy.
    await root.trigger("keydown", { key: "b", metaKey: true });
    await flushPromises();
    expect(calls("palette_copy")).toEqual([]);
    await root.trigger("keydown", { key: "ArrowDown" });
    await root.trigger("keydown", { key: "c", metaKey: true });
    await flushPromises();
    await root.trigger("keydown", { key: "b", metaKey: true });
    await flushPromises();
    expect(calls("palette_copy")).toEqual([
      { vault: { kind: "private", id: 1 }, id: 1, revision: "r1", unlock: 4, what: "secret" },
      { vault: { kind: "private", id: 1 }, id: 1, revision: "r1", unlock: 4, what: "username" },
    ]);
    // Ctrl is not the copy modifier on macOS.
    await root.trigger("keydown", { key: "c", ctrlKey: true });
    await flushPromises();
    expect(calls("palette_copy")).toHaveLength(2);
    // Wraps around.
    await root.trigger("keydown", { key: "ArrowUp" });
    await root.trigger("keydown", { key: "ArrowUp" });
    await root.trigger("keydown", { key: "c", metaKey: true });
    await flushPromises();
    expect(calls("palette_copy").at(-1)).toMatchObject({ id: 2 });
    w.unmount();
  });

  it("uses Ctrl on Windows, refuses top secrets and shows copy errors", async () => {
    Object.defineProperty(navigator, "userAgent", { value: "Windows NT 10.0", configurable: true });
    results = { standing: "ready", hits: [hit(5, "Bank", "login", "top"), hit(6, "Mail")] };
    const w = await mountOpen();
    const root = w.get("[data-test=palette]");
    await root.trigger("keydown", { key: "c", ctrlKey: true });
    await flushPromises();
    expect(calls("palette_copy")).toEqual([]);
    expect(w.get("[data-test=palette-error]").text()).toContain("top");
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "palette_copy") throw { code: "E_NOTHING_TO_COPY", status: 0, message: null };
      return cmd === "palette_search" ? results : null;
    });
    await root.trigger("keydown", { key: "ArrowDown" });
    await root.trigger("keydown", { key: "c", ctrlKey: true });
    await flushPromises();
    expect(calls("palette_copy")).toEqual([{ vault: { kind: "private", id: 1 }, id: 6, revision: "r6", unlock: 4, what: "secret" }]);
    expect(w.get("[data-test=palette-error]").text()).toContain("pust");
    w.unmount();
  });

  it("catches up when it was opened before it was listening", async () => {
    let state = { open: true, generation: 3, query: "Mail" as string | null };
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "palette_state") return state;
      return cmd === "palette_search" ? results : null;
    });
    const w = mount(PaletteApp);
    await flushPromises();
    expect(calls("palette_search")).toEqual([{ query: "Mail" }]);
    w.unmount();
    // Closed: a fresh page asks nothing.
    state = { open: false, generation: 4, query: null };
    invoke.mockClear();
    mount(PaletteApp).unmount();
    await flushPromises();
    expect(calls("palette_search")).toEqual([]);
  });

  it("ignores stale openings and state answers", async () => {
    let answer: (v: unknown) => void = () => {};
    invoke.mockImplementation(async (cmd: string) => {
      // The catch-up answer arrives late, after the events below.
      if (cmd === "palette_state") return new Promise((r) => (answer = r));
      return cmd === "palette_search" ? results : null;
    });
    const w = mount(PaletteApp);
    await flushPromises();
    emit("palette-opened", { generation: 5, query: "a" });
    emit("palette-closed", { generation: 6 });
    // Opened (5) and closed (6) before the answer came: it stays closed.
    answer({ open: true, generation: 5, query: "a" });
    await flushPromises();
    expect(calls("palette_search")).toEqual([{ query: "a" }]);
    expect(w.findAll("[data-test=palette-hit]")).toHaveLength(0);
    // A repeated event for an opening already handled starts nothing.
    emit("palette-opened", { generation: 7, query: "b" });
    emit("palette-opened", { generation: 7, query: "b" });
    await flushPromises();
    expect(calls("palette_search")).toEqual([{ query: "a" }, { query: "b" }]);
    await flushPromises();
    expect(w.findAll("[data-test=palette-hit]")).toHaveLength(3);
    // A close older than that opening (emitted out of order) leaves it alone.
    emit("palette-closed", { generation: 6 });
    await flushPromises();
    expect(w.findAll("[data-test=palette-hit]")).toHaveLength(3);
    expect((w.get("[data-test=palette-query]").element as HTMLInputElement).value).toBe("b");
    w.unmount();
  });

  it("drops a copy answer from an earlier opening", async () => {
    Object.defineProperty(navigator, "userAgent", { value: "Macintosh", configurable: true });
    let fail: (e: unknown) => void = () => {};
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "palette_copy") return new Promise((_, reject) => (fail = reject));
      return cmd === "palette_search" ? results : null;
    });
    const w = await mountOpen();
    const root = w.get("[data-test=palette]");
    await root.trigger("keydown", { key: "c", metaKey: true });
    emit("palette-closed", { generation: 2 });
    emit("palette-opened", { generation: 3, query: null });
    await flushPromises();
    // The new opening may copy at once; the old answer neither blocks it nor shows an error.
    fail({ code: "E_SUPERSEDED", status: 0, message: null });
    await flushPromises();
    expect(w.find("[data-test=palette-error]").exists()).toBe(false);
    await root.trigger("keydown", { key: "c", metaKey: true });
    expect(calls("palette_copy")).toHaveLength(2);
    w.unmount();
  });

  it("drops the listed hits when a search fails", async () => {
    const w = await mountOpen();
    expect(w.findAll("[data-test=palette-hit]")).toHaveLength(3);
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "palette_search") throw { code: "E_CACHE", status: 0, message: null };
      return null;
    });
    await w.get("[data-test=palette-query]").setValue("x");
    await flushPromises();
    expect(w.findAll("[data-test=palette-hit]")).toHaveLength(0);
    expect(w.find("[data-test=palette-error]").exists()).toBe(true);
    w.unmount();
  });

  it("types the selected login on Enter, never anything else", async () => {
    const w = await mountOpen();
    const root = w.get("[data-test=palette]");
    // API (an API key) is first: Enter does nothing there.
    expect(w.find("[data-test=hint-type]").exists()).toBe(false);
    await root.trigger("keydown", { key: "Enter" });
    expect(calls("palette_autotype")).toEqual([]);
    await root.trigger("keydown", { key: "ArrowDown" });
    expect(w.find("[data-test=hint-type]").exists()).toBe(true);
    // Mid-composition (an IME), or with a modifier: not a submit.
    await root.trigger("keydown", { key: "Enter", isComposing: true });
    await root.trigger("keydown", { key: "Enter", shiftKey: true });
    expect(calls("palette_autotype")).toEqual([]);
    await root.trigger("keydown", { key: "Enter" });
    await flushPromises();
    expect(calls("palette_autotype")).toEqual([{ vault: { kind: "private", id: 1 }, id: 1, revision: "r1", unlock: 4 }]);
    w.unmount();
  });

  it("refuses to type a top login and shows why typing could not start", async () => {
    results = { standing: "ready", hits: [hit(5, "Bank", "login", "top"), hit(6, "Mail")] };
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "palette_autotype") throw { code: "E_NO_TARGET", status: 0, message: null };
      return cmd === "palette_search" ? results : null;
    });
    const w = await mountOpen();
    const root = w.get("[data-test=palette]");
    await root.trigger("keydown", { key: "Enter" });
    await flushPromises();
    expect(calls("palette_autotype")).toEqual([]);
    expect(w.get("[data-test=palette-error]").text()).toMatch(/top/i);
    await root.trigger("keydown", { key: "ArrowDown" });
    await root.trigger("keydown", { key: "Enter" });
    await flushPromises();
    expect(calls("palette_autotype")).toHaveLength(1);
    expect(w.find("[data-test=palette-error]").exists()).toBe(true);
    w.unmount();
  });

  it("shows auto-type's picker and notices", async () => {
    setLocale("en");
    const w = mount(PaletteApp, { attachTo: document.body });
    await flushPromises();
    emit("palette-opened", { generation: 1, query: null, picker: true, notice: null });
    await flushPromises();
    expect(w.find("[data-test=palette-picker]").exists()).toBe(true);
    emit("palette-closed", { generation: 2 });
    await flushPromises();
    expect(w.find("[data-test=palette-picker]").exists()).toBe(false);

    // A partial type always says so.
    const notice = { code: "ABORTED", reason: "FOCUS_CHANGED", eventsPosted: 12 };
    emit("palette-opened", { generation: 3, query: null, picker: false, notice });
    await flushPromises();
    const text = w.get("[data-test=palette-notice]").text();
    expect(text.length).toBeGreaterThan(0);
    expect(w.find("[data-test=palette-allow-accessibility]").exists()).toBe(false);

    // Missing permission: a way to System Settings.
    emit("palette-opened", { generation: 4, query: null, picker: false, notice: { code: "NOT_PERMITTED", reason: null, eventsPosted: null } });
    await flushPromises();
    await w.get("[data-test=palette-allow-accessibility]").trigger("click");
    expect(calls("request_accessibility")).toHaveLength(1);
    // Enter on the button is the button's, not a type (a login is selected).
    await w.get("[data-test=palette]").trigger("keydown", { key: "ArrowDown" });
    await w.get("[data-test=palette-allow-accessibility]").trigger("keydown", { key: "Enter" });
    expect(calls("palette_autotype")).toEqual([]);
    await w.get("[data-test=palette]").trigger("keydown", { key: "Enter" });
    expect(calls("palette_autotype")).toHaveLength(1);
    w.unmount();
  });

  it("closes on Escape", async () => {
    const w = await mountOpen();
    await w.get("[data-test=palette]").trigger("keydown", { key: "Escape" });
    expect(calls("palette_hide")).toHaveLength(1);
    w.unmount();
  });
});
