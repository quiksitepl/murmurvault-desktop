import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...args: unknown[]) => invoke(...args) }));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

import EntryDetail from "../src/components/EntryDetail.vue";
import type { Entry } from "../src/lib/entries";
import { setLocale } from "../src/lib/i18n";
import type { Item } from "../src/lib/unlock";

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
const login: Entry = {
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
    { key: "url", secret: false, empty: true, value: null },
    { key: "notes", secret: false, empty: true, value: null },
  ],
};

const calls = (cmd: string) => invoke.mock.calls.filter(([c]) => c === cmd).map(([, a]) => a);

const backend = (entry: Entry = login) =>
  invoke.mockImplementation(async (cmd: string, args: { field?: string } = {}) => {
    switch (cmd) {
      case "vault_entry":
        return entry;
      case "vault_entry_reveal":
        return args.field === "password" ? "hunter2" : "";
      case "vault_entry_copy":
        if (args.field === "url") throw { code: "E_NOTHING_TO_COPY", status: 0, message: null };
        return { clearAfterSecs: 30 };
      default:
        return null;
    }
  });

beforeEach(() => {
  invoke.mockReset();
  setLocale("en");
});

const mountDetail = (it: Item = item) =>
  mount(EntryDetail, { props: { vault, item: it, vaultName: "Personal", updated: null } });

describe("EntryDetail", () => {
  it("shows unmasked fields and masks secret ones until an explicit reveal", async () => {
    backend();
    const w = mountDetail();
    await flushPromises();
    expect(calls("vault_entry")).toEqual([{ vault, id: 7, revision: "r1" }]);
    expect(w.get("[data-test=field-username] [data-test=value]").text()).toBe("ada");
    expect(w.find("[data-test=field-password] [data-test=masked]").exists()).toBe(true);
    expect(w.text()).not.toContain("hunter2");
    // Empty fields offer nothing.
    expect(w.find("[data-test=copy-url]").exists()).toBe(false);

    await w.get("[data-test=reveal-password]").trigger("click");
    await flushPromises();
    expect(calls("vault_entry_reveal")).toEqual([{ vault, id: 7, revision: "r1", unlock: 5, field: "password" }]);
    expect(w.get("[data-test=field-password] [data-test=value]").text()).toBe("hunter2");

    await w.get("[data-test=reveal-password]").trigger("click");
    expect(w.text()).not.toContain("hunter2");
  });

  it("copies through Rust: the webview sends the field name, never the value", async () => {
    backend();
    const w = mountDetail();
    await flushPromises();
    await w.get("[data-test=copy-password]").trigger("click");
    await flushPromises();
    expect(calls("vault_entry_copy")).toEqual([{ vault, id: 7, revision: "r1", unlock: 5, field: "password" }]);
    expect(calls("vault_entry_reveal")).toEqual([]);
    expect(w.get("[data-test=notice]").text()).toBe(
      "Copied. MurmurVault will try to clear it from the clipboard in 30 s unless you copy something else.",
    );
  });

  it("shows copy failures by meaning", async () => {
    backend({
      ...login,
      fields: [{ key: "url", secret: false, empty: false, value: "https://x" }],
    });
    const w = mountDetail();
    await flushPromises();
    await w.get("[data-test=copy-url]").trigger("click");
    await flushPromises();
    expect(w.get("[data-test=entry-error]").text()).toBe("That field is empty, nothing was copied.");
  });

  it("keeps a top entry's values sealed", async () => {
    backend({ ...login, tier: "top", fields: [] });
    const w = mountDetail({ ...item, tier: "top" });
    await flushPromises();
    expect(w.find("[data-test=top-reveal]").exists()).toBe(true);
    expect(w.find("[data-test=fields] [data-test^=field-]").exists()).toBe(false);
  });

  it("asks for the revision on screen and never copies another one", async () => {
    backend();
    const shown = { ...item, revision: "r2" };
    const w = mountDetail(shown);
    await flushPromises();
    expect(calls("vault_entry")).toEqual([{ vault, id: 7, revision: "r2" }]);
    // Edited on the web and synced: Rust refuses the old revision.
    invoke.mockImplementation(async () => {
      throw { code: "E_CHANGED", status: 0, message: null };
    });
    await w.get("[data-test=copy-password]").trigger("click");
    await flushPromises();
    expect(w.get("[data-test=entry-error]").text()).toBe("This entry changed. Try again.");
  });

  it("refuses the webview's own copy of field values", async () => {
    backend();
    const w = mountDetail();
    await flushPromises();
    const value = w.get("[data-test=field-username] [data-test=value]").element;
    expect(value.classList.contains("selectable")).toBe(false);
    const copy = new Event("copy", { bubbles: true, cancelable: true });
    value.dispatchEvent(copy);
    expect(copy.defaultPrevented).toBe(true);
  });

  it("copies one at a time in click order, skips a superseded one and shows only the latest outcome", async () => {
    backend({
      ...login,
      fields: [...login.fields.slice(0, 2), { key: "url", secret: false, empty: false, value: "https://x" }],
    });
    const w = mountDetail();
    await flushPromises();
    const answers: Array<{ ok: (v: unknown) => void; fail: (e: unknown) => void }> = [];
    invoke.mockImplementation(() => new Promise((ok, fail) => answers.push({ ok, fail })));
    await w.get("[data-test=copy-password]").trigger("click");
    await w.get("[data-test=copy-username]").trigger("click");
    await w.get("[data-test=copy-url]").trigger("click");
    await flushPromises();
    // Only the first runs; the others wait for it.
    expect(calls("vault_entry_copy").map((a) => a.field)).toEqual(["password"]);
    answers[0]!.fail({ code: "E_CLIPBOARD", status: 0, message: null });
    await flushPromises();
    // The username copy was superseded by the URL one before it could run.
    expect(calls("vault_entry_copy").map((a) => a.field)).toEqual(["password", "url"]);
    answers[1]!.ok({ clearAfterSecs: 30 });
    await flushPromises();
    expect(w.find("[data-test=entry-error]").exists()).toBe(false);
    expect(w.get("[data-test=notice]").text()).toContain("Copied.");
  });

  it("never runs a queued copy once its view is gone", async () => {
    backend();
    const first = mountDetail();
    await flushPromises();
    let answer: (v: unknown) => void = () => {};
    invoke.mockImplementation(() => new Promise((ok) => (answer = ok)));
    await first.get("[data-test=copy-password]").trigger("click");
    await first.get("[data-test=copy-username]").trigger("click");
    // The view goes (vault locked) while the username copy waits its turn.
    first.unmount();
    answer({ clearAfterSecs: 30 });
    await flushPromises();
    expect(calls("vault_entry_copy").map((a) => a.field)).toEqual(["password"]);
  });

  it("leaves a copy that cleared the clipboard to the app-wide warning", async () => {
    backend();
    const w = mountDetail();
    await flushPromises();
    invoke.mockImplementationOnce(async () => {
      throw { code: "E_CLIPBOARD_CLEARED", status: 0, message: null };
    });
    await w.get("[data-test=copy-password]").trigger("click");
    await flushPromises();
    expect(w.find("[data-test=notice]").exists()).toBe(false);
    expect(w.find("[role=alert]").exists()).toBe(false);
  });

  it("drops the previous confirmation as soon as another copy starts", async () => {
    backend();
    const w = mountDetail();
    await flushPromises();
    await w.get("[data-test=copy-password]").trigger("click");
    await flushPromises();
    expect(w.find("[data-test=notice]").exists()).toBe(true);
    let answer: (v: unknown) => void = () => {};
    invoke.mockImplementation(() => new Promise((ok) => (answer = ok)));
    await w.get("[data-test=copy-username]").trigger("click");
    await flushPromises();
    expect(w.find("[data-test=notice]").exists()).toBe(false);
    // Settled, so the shared copy queue moves on for later tests.
    answer({ clearAfterSecs: 30 });
    await flushPromises();
  });

  it("a late reveal never undoes Hide", async () => {
    backend();
    const w = mountDetail();
    await flushPromises();
    let answer: (v: string) => void = () => {};
    invoke.mockImplementation(() => new Promise((resolve) => (answer = resolve)));
    await w.get("[data-test=reveal-password]").trigger("click");
    // Hide (or a second click) while the reveal is out cancels it.
    await w.get("[data-test=reveal-password]").trigger("click");
    answer("hunter2");
    await flushPromises();
    expect(w.text()).not.toContain("hunter2");
    expect(calls("vault_entry_reveal")).toHaveLength(1);
  });
});
