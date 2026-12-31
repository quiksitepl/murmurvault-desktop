import { flushPromises, mount } from "@vue/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
const listeners = new Map<string, Set<(e: { payload: unknown }) => void>>();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...args: unknown[]) => invoke(...args) }));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (name: string, cb: (e: { payload: unknown }) => void) => {
    const set = listeners.get(name) ?? new Set();
    set.add(cb);
    listeners.set(name, set);
    return () => set.delete(cb);
  }),
}));

import PaletteApp from "../src/components/PaletteApp.vue";
import { noticeMessage } from "../src/lib/autotype";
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
const emit = (name: string, payload: unknown = null) => listeners.get(name)?.forEach((cb) => cb({ payload }));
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
    // Signed out: the main window is where to sign in.
    results = { standing: "signedOut", hits: [] };
    emit("session-changed", {});
    await flushPromises();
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

  it("uses Ctrl on Windows, leaves top secrets to Rust and shows copy errors", async () => {
    Object.defineProperty(navigator, "userAgent", { value: "Windows NT 10.0", configurable: true });
    results = { standing: "ready", hits: [hit(5, "Bank", "login", "top"), hit(6, "Mail")] };
    const w = await mountOpen();
    // A top entry copies only what its reveal opened: unrevealed, Rust says so.
    invoke.mockImplementation(async (cmd: string, args: { id?: number }) => {
      if (cmd === "palette_copy")
        throw { code: args.id === 5 ? "E_TOP_SECRET" : "E_NOTHING_TO_COPY", status: 0, message: null };
      return cmd === "palette_search" ? results : null;
    });
    const root = w.get("[data-test=palette]");
    await root.trigger("keydown", { key: "c", ctrlKey: true });
    await flushPromises();
    expect(calls("palette_copy")).toHaveLength(1);
    expect(w.get("[data-test=palette-error]").text()).toContain("top");
    await root.trigger("keydown", { key: "ArrowDown" });
    await root.trigger("keydown", { key: "c", ctrlKey: true });
    await flushPromises();
    expect(calls("palette_copy").at(-1)).toEqual({ vault: { kind: "private", id: 1 }, id: 6, revision: "r6", unlock: 4, what: "secret" });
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

  it("leaves a top login to Rust and shows why typing could not start", async () => {
    results = { standing: "ready", hits: [hit(5, "Bank", "login", "top"), hit(6, "Mail")] };
    invoke.mockImplementation(async (cmd: string, args: { id?: number }) => {
      if (cmd === "palette_autotype")
        throw { code: args.id === 5 ? "E_TOP_SECRET" : "E_NO_TARGET", status: 0, message: null };
      return cmd === "palette_search" ? results : null;
    });
    const w = await mountOpen();
    const root = w.get("[data-test=palette]");
    await root.trigger("keydown", { key: "Enter" });
    await flushPromises();
    expect(calls("palette_autotype")).toHaveLength(1);
    expect(w.get("[data-test=palette-error]").text()).toMatch(/top/i);
    await root.trigger("keydown", { key: "ArrowDown" });
    await root.trigger("keydown", { key: "Enter" });
    await flushPromises();
    expect(calls("palette_autotype")).toHaveLength(2);
    expect(w.find("[data-test=palette-error]").exists()).toBe(true);
    w.unmount();
  });

  it("shows why a single match must be chosen above the picker's list", async () => {
    setLocale("en");
    results = { standing: "ready", hits: [hit(1, "GitHub")] };
    const w = mount(PaletteApp, { attachTo: document.body });
    await flushPromises();
    const notice = { code: "URL_UNKNOWN", reason: null, eventsPosted: null };
    emit("palette-opened", { generation: 1, query: null, picker: true, notice });
    await flushPromises();
    // The notice takes the picker's place above the list; the one match is listed, not typed.
    expect(w.get("[data-test=palette-notice]").text()).toBe(noticeMessage(notice));
    expect(w.find("[data-test=palette-picker]").exists()).toBe(false);
    expect(w.findAll("[data-test=palette-hit]")).toHaveLength(1);
    const html = w.html();
    expect(html.indexOf('data-test="palette-notice"')).toBeLessThan(html.indexOf('data-test="palette-hits"'));
    expect(calls("palette_autotype")).toEqual([]);
    // Enter on it types it.
    await w.get("[data-test=palette]").trigger("keydown", { key: "Enter" });
    await flushPromises();
    expect(calls("palette_autotype")).toHaveLength(1);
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

  it("counts input here as activity for the unlocked vaults", async () => {
    const w = await mountOpen();
    expect(calls("vaults_touch")).toHaveLength(0);
    await w.get("[data-test=palette-query]").trigger("keydown", { key: "g" });
    expect(calls("vaults_touch")).toHaveLength(1);
    w.unmount();
  });

  it("closes on Escape", async () => {
    const w = await mountOpen();
    await w.get("[data-test=palette]").trigger("keydown", { key: "Escape" });
    expect(calls("palette_hide")).toHaveLength(1);
    w.unmount();
  });
});

describe("PaletteApp unlock", () => {
  const vault = (kind: "private" | "team", id: number, name: string, passkeys = 0, status = "active") => ({
    kind,
    id,
    name,
    position: id,
    secretsTotal: 0,
    topEnabled: false,
    autoLockMinutes: 10,
    passkeys,
    syncedAt: null,
    team: kind === "team" ? { ownerName: "O", role: "member", permission: "read", status, rekeyRequired: false, can: null } : null,
  });
  let lists: unknown;
  let quick: unknown;
  let unlock: (cmd: string, args: unknown) => Promise<unknown>;
  let resume: () => Promise<unknown>;

  beforeEach(() => {
    setLocale("en");
    results = { standing: "locked", hits: [] };
    lists = {
      vaults: [vault("private", 1, "Personal"), vault("private", 2, "Work", 1)],
      teamVaults: [vault("team", 7, "Team"), vault("team", 8, "Invited", 0, "pending")],
      teamAvailable: true,
    };
    quick = { method: "touchId", available: true, enrolled: [{ kind: "private", id: 2 }] };
    unlock = async () => {
      results = { standing: "ready", hits: [hit(1, "GitHub")] };
      return null;
    };
    resume = async () => null;
    invoke.mockImplementation(async (cmd: string, args: unknown) => {
      switch (cmd) {
        case "palette_search":
          return results;
        case "vaults_list":
          return lists;
        case "quick_unlock_status":
          return quick;
        case "vault_unlock_passphrase":
        case "vault_unlock_passkey":
        case "vault_unlock_quick":
          return unlock(cmd, args);
        case "palette_resume":
          return resume();
        default:
          return null;
      }
    });
  });

  const open = async (view: { waiting?: boolean; autoPrompt?: boolean } = {}) => {
    const w = mount(PaletteApp, { attachTo: document.body });
    await flushPromises();
    emit("palette-opened", { generation: 1, query: null, picker: false, waiting: false, notice: null, ...view });
    await flushPromises();
    return w;
  };

  it("offers the unlockable vaults with their methods, quick unlock first", async () => {
    const w = await open();
    // No search field while there is nothing to search.
    expect(w.find("[data-test=palette-query]").exists()).toBe(false);
    expect(w.get("[data-test=palette-standing]").text()).toBe("Unlock a vault to search it.");
    const options = w.findAll("[data-test=palette-unlock-vault] option").map((o) => o.text());
    // A pending invitation can't be unlocked.
    expect(options).toEqual(["Personal", "Work", "Team"]);
    // The vault with quick unlock on is chosen, its button focused.
    expect((w.get("[data-test=palette-unlock-vault]").element as HTMLSelectElement).value).toBe("private:2");
    expect(document.activeElement).toBe(w.get("[data-test=palette-unlock-quick]").element);
    expect(w.get("[data-test=palette-unlock-quick]").text()).toContain("Touch ID");
    expect(w.find("[data-test=palette-unlock-passkey]").exists()).toBe(true);
    // Another vault: only its own methods, the passphrase focused.
    await w.get("[data-test=palette-unlock-vault]").setValue("private:1");
    await flushPromises();
    expect(w.find("[data-test=palette-unlock-quick]").exists()).toBe(false);
    expect(w.find("[data-test=palette-unlock-passkey]").exists()).toBe(false);
    expect(document.activeElement).toBe(w.get("[data-test=palette-unlock-passphrase]").element);
    // Team vaults switched off on the server: not offered.
    lists = { ...(lists as object), teamAvailable: false };
    emit("vaults-changed", { what: "lists" });
    await flushPromises();
    expect(w.findAll("[data-test=palette-unlock-vault] option").map((o) => o.text())).toEqual(["Personal", "Work"]);
    w.unmount();
  });

  it("unlocks with the passphrase, then searches; Enter submits the form, never types", async () => {
    quick = { method: "touchId", available: false, enrolled: [] };
    const w = await open();
    const field = w.get("[data-test=palette-unlock-passphrase]");
    await field.setValue("correct horse");
    // Enter in the field: the form's, not the palette's auto-type.
    await field.trigger("keydown", { key: "Enter" });
    expect(calls("palette_autotype")).toEqual([]);
    await w.get("[data-test=palette-unlock-form]").trigger("submit");
    await flushPromises();
    expect(calls("vault_unlock_passphrase")).toEqual([{ vault: { kind: "private", id: 1 }, passphrase: "correct horse" }]);
    expect(calls("palette_resume")).toEqual([{ generation: 1 }]);
    // Unlocked: the search is back with what can now be found.
    expect(w.find("[data-test=palette-unlock]").exists()).toBe(false);
    expect(names(w)[0]).toContain("GitHub");
    w.unmount();
  });

  it("unlocks with Touch ID or a passkey, and shows why one failed", async () => {
    unlock = async (cmd) => {
      if (cmd === "vault_unlock_passkey") throw { code: "E_BUSY", status: 0, message: null };
      throw { code: "E_QUICK_CANCELLED", status: 0, message: null };
    };
    const w = await open();
    await w.get("[data-test=palette-unlock-quick]").trigger("click");
    await flushPromises();
    expect(calls("vault_unlock_quick")).toEqual([{ vault: { kind: "private", id: 2 }, prompt: "unlock the vault “Work”", opening: null }]);
    // Asked again: a stale enrolment is dropped in Rust.
    expect(calls("quick_unlock_status")).toHaveLength(2);
    expect(w.get("[data-test=palette-unlock-error]").text()).toBe("Quick unlock was cancelled.");
    await w.get("[data-test=palette-unlock-passkey]").trigger("click");
    await flushPromises();
    expect(calls("vault_unlock_passkey")).toEqual([{ vault: { kind: "private", id: 2 } }]);
    expect(w.get("[data-test=palette-unlock-error]").text()).toContain("Another unlock prompt");
    // Nothing unlocked: auto-type isn't asked to go on.
    expect(calls("palette_resume")).toEqual([]);
    w.unmount();
  });

  it("keeps the unlock on screen while auto-type goes on, then takes the new opening", async () => {
    let decided: (v: unknown) => void = () => {};
    resume = () => new Promise((r) => (decided = r));
    const w = await open({ waiting: true });
    expect(w.get("[data-test=palette-standing]").text()).toBe("Unlock a vault to fill this window.");
    await w.get("[data-test=palette-unlock-quick]").trigger("click");
    await flushPromises();
    expect(calls("palette_resume")).toEqual([{ generation: 1 }]);
    // The keyring event lists what unlocked, but no hit can be typed while Rust decides.
    emit("keyring-changed", { what: "unlocked", vault: { kind: "private", id: 2 } });
    await flushPromises();
    expect(w.find("[data-test=palette-resuming]").exists()).toBe(true);
    expect(w.find("[data-test=palette-hit]").exists()).toBe(false);
    await w.get("[data-test=palette]").trigger("keydown", { key: "Enter" });
    expect(calls("palette_autotype")).toEqual([]);
    // Rust found several logins: the picker replaces the unlock.
    emit("palette-opened", { generation: 2, query: null, picker: true, waiting: false, notice: null });
    decided(null);
    await flushPromises();
    expect(w.find("[data-test=palette-resuming]").exists()).toBe(false);
    expect(w.find("[data-test=palette-picker]").exists()).toBe(true);
    expect(names(w)[0]).toContain("GitHub");
    w.unmount();
  });

  it("keeps the keys working: focus goes to the search after an unlock, to the palette while resuming", async () => {
    quick = { method: "touchId", available: false, enrolled: [] };
    const w = await open();
    await w.get("[data-test=palette-unlock-passphrase]").setValue("pw");
    await w.get("[data-test=palette-unlock-form]").trigger("submit");
    await flushPromises();
    expect(document.activeElement).toBe(w.get("[data-test=palette-query]").element);
    w.unmount();

    let decided: (v: unknown) => void = () => {};
    resume = () => new Promise((r) => (decided = r));
    results = { standing: "locked", hits: [] };
    const v = await open({ waiting: true });
    await v.get("[data-test=palette-unlock-passphrase]").setValue("pw");
    await v.get("[data-test=palette-unlock-form]").trigger("submit");
    await flushPromises();
    expect(v.find("[data-test=palette-resuming]").exists()).toBe(true);
    expect(document.activeElement).toBe(v.get("[data-test=palette]").element);
    // Escape still closes.
    await v.get("[data-test=palette]").trigger("keydown", { key: "Escape" });
    expect(calls("palette_hide")).toHaveLength(1);
    decided(null);
    await flushPromises();
    v.unmount();
  });

  it("resumes auto-type even when the keyring event's search lands before the unlock answers", async () => {
    let answer: () => void = () => {};
    unlock = () => new Promise((r) => (answer = () => r(null)));
    quick = { method: "touchId", available: false, enrolled: [] };
    const w = await open({ waiting: true });
    await w.get("[data-test=palette-unlock-passphrase]").setValue("pw");
    await w.get("[data-test=palette-unlock-form]").trigger("submit");
    await flushPromises();
    // Rust announces the unlock first; the search now finds entries.
    results = { standing: "ready", hits: [hit(1, "GitHub")] };
    emit("keyring-changed", { what: "unlocked", vault: { kind: "private", id: 1 } });
    await flushPromises();
    // No hit to type yet: the unlock is still waiting for its answer.
    expect(w.find("[data-test=palette-hit]").exists()).toBe(false);
    expect(w.find("[data-test=palette-unlock]").exists()).toBe(true);
    // Enter (a repeat in the field) types nothing meanwhile.
    await w.get("[data-test=palette]").trigger("keydown", { key: "Enter" });
    expect(calls("palette_autotype")).toEqual([]);
    answer();
    await flushPromises();
    expect(calls("palette_resume")).toEqual([{ generation: 1 }]);
    w.unmount();
  });

  it("forgets an unlock answer from an earlier opening", async () => {
    let finish: () => void = () => {};
    unlock = () =>
      new Promise((r) => {
        finish = () => {
          results = { standing: "ready", hits: [] };
          r(null);
        };
      });
    quick = { method: "touchId", available: false, enrolled: [] };
    const w = await open({ waiting: true });
    await w.get("[data-test=palette-unlock-passphrase]").setValue("pw");
    await w.get("[data-test=palette-unlock-form]").trigger("submit");
    emit("palette-closed", { generation: 2 });
    await flushPromises();
    finish();
    await flushPromises();
    // The palette closed meanwhile: no other opening's auto-type goes on.
    expect(calls("palette_resume")).toEqual([]);
    w.unmount();
  });

  const quickCalls = () => calls("vault_unlock_quick");
  const auto = { vault: { kind: "private", id: 2 }, prompt: "unlock the vault “Work”", opening: 1 };

  it("starts Touch ID by itself when a shortcut opened it, and goes on as after a press", async () => {
    const w = await open({ waiting: true, autoPrompt: true });
    expect(quickCalls()).toEqual([auto]);
    expect(calls("palette_resume")).toEqual([{ generation: 1 }]);
    w.unmount();
  });

  it.each(["E_QUICK_CANCELLED", "E_SUPERSEDED", "E_BUSY"])("stays quiet and doesn't ask again after %s", async (code) => {
    unlock = async () => {
      throw { code, status: 0, message: null };
    };
    const w = await open({ autoPrompt: true });
    expect(quickCalls()).toHaveLength(1);
    expect(w.find("[data-test=palette-unlock-error]").exists()).toBe(false);
    expect(document.activeElement).toBe(w.get("[data-test=palette-unlock-quick]").element);
    emit("vaults-changed", { what: "lists" });
    emit("keyring-changed", { what: "locked", vault: { kind: "private", id: 1 } });
    await flushPromises();
    expect(quickCalls()).toHaveLength(1);
    // A press still works, and says why it failed.
    await w.get("[data-test=palette-unlock-quick]").trigger("click");
    await flushPromises();
    expect(quickCalls()[1]).toEqual({ ...auto, opening: null });
    expect(w.find("[data-test=palette-unlock-error]").exists()).toBe(true);
    w.unmount();
  });

  it("shows any other failure of a prompt it started", async () => {
    unlock = async () => {
      throw { code: "E_QUICK_STALE", status: 0, message: null };
    };
    const w = await open({ autoPrompt: true });
    expect(w.find("[data-test=palette-unlock-error]").exists()).toBe(true);
    w.unmount();
  });

  it("asks once per opening", async () => {
    unlock = async () => {
      throw { code: "E_QUICK_CANCELLED", status: 0, message: null };
    };
    const w = await open({ autoPrompt: true });
    emit("palette-closed", { generation: 2 });
    await flushPromises();
    emit("palette-opened", { generation: 3, query: null, picker: false, waiting: false, notice: null, autoPrompt: true });
    await flushPromises();
    expect(quickCalls().map((c) => (c as { opening: number }).opening)).toEqual([1, 3]);
    w.unmount();
  });

  it("waits for a press when not opened for it, or when the vault to unlock is a guess", async () => {
    const notice = await open();
    expect(quickCalls()).toEqual([]);
    notice.unmount();
    quick = { method: "touchId", available: true, enrolled: [{ kind: "private", id: 1 }, { kind: "private", id: 2 }] };
    const several = await open({ autoPrompt: true });
    expect(quickCalls()).toEqual([]);
    several.unmount();
    quick = { method: "touchId", available: false, enrolled: [{ kind: "private", id: 2 }] };
    const unavailable = await open({ autoPrompt: true });
    expect(quickCalls()).toEqual([]);
    unavailable.unmount();
  });

  it("never starts it for a vault that locks later under an open palette", async () => {
    results = { standing: "ready", hits: [hit(1, "GitHub")] };
    const w = await open({ autoPrompt: true });
    results = { standing: "locked", hits: [] };
    emit("keyring-changed", { what: "locked", vault: { kind: "private", id: 2 } });
    await flushPromises();
    expect(w.find("[data-test=palette-unlock-quick]").exists()).toBe(true);
    expect(quickCalls()).toEqual([]);
    w.unmount();
  });

  it("says when there is no vault to unlock", async () => {
    lists = { vaults: [], teamVaults: [vault("team", 8, "Invited", 0, "pending")], teamAvailable: true };
    const w = await open();
    expect(w.find("[data-test=palette-unlock-none]").exists()).toBe(true);
    await w.get("[data-test=palette-open-main]").trigger("click");
    expect(calls("palette_open_main")).toHaveLength(1);
    w.unmount();
  });
});
