import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
const listeners = new Map<string, (e: { payload: unknown }) => void>();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...args: unknown[]) => invoke(...args) }));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (name: string, cb: (e: { payload: unknown }) => void) => {
    listeners.set(name, cb);
    return () => listeners.delete(name);
  }),
}));

import App from "../src/App.vue";
import UpdateActions from "../src/components/UpdateActions.vue";
import { setLocale } from "../src/lib/i18n";
import { followUpdates, type UpdateStatus, updates } from "../src/lib/updates";

/** Rust emits the new status after every change. */
const emitStatus = (s: UpdateStatus) => {
  listeners.get("update-changed")?.({ payload: s });
  updates.value = s;
  return s;
};
const fail = (code: string) => ({ code, status: 0, message: null });
const calls = (cmd: string) => invoke.mock.calls.filter(([c]) => c === cmd);
let revision = 0;
const status = (over: Partial<UpdateStatus> = {}): UpdateStatus => ({
  revision: ++revision,
  channel: "github",
  current: "1.0.0",
  available: null,
  checking: false,
  installing: false,
  ...over,
});
const session = (over: Record<string, unknown> = {}) => ({
  revision: 1,
  state: "signedOut",
  me: null,
  frozenUntil: null,
  upgradeRequired: false,
  signedOutReason: null,
  server: "murmurvault.com",
  signingIn: false,
  wipePending: false,
  ...over,
});

beforeEach(() => {
  invoke.mockReset();
  listeners.clear();
  updates.value = null;
  setLocale("en");
});

describe("update actions", () => {
  it("checks on macOS and says when nothing is newer", async () => {
    updates.value = status();
    invoke.mockImplementation(async (cmd: string) => (cmd === "check_update" ? emitStatus(status()) : undefined));
    const w = mount(UpdateActions);
    await w.get("[data-test=update-check]").trigger("click");
    await flushPromises();
    expect(calls("check_update")).toHaveLength(1);
    expect(w.get("[data-test=update-latest]").text()).toBe("You have the latest version.");
    expect(w.find("[data-test=update-install]").exists()).toBe(false);
  });

  it("offers the install once the feed has a newer version, and shows its failure", async () => {
    updates.value = status();
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "check_update") return emitStatus(status({ available: "1.1.0" }));
      if (cmd === "install_update") throw fail("E_UPDATE_INSTALL");
    });
    const w = mount(UpdateActions);
    await w.get("[data-test=update-check]").trigger("click");
    await flushPromises();
    expect(w.find("[data-test=update-latest]").exists()).toBe(false);
    await w.get("[data-test=update-install]").trigger("click");
    await flushPromises();
    expect(calls("install_update")).toHaveLength(1);
    expect(w.get("[data-test=update-error]").text()).toBe("Could not install the update. Try again.");
  });

  it("can't start a second install while one runs", async () => {
    updates.value = status({ available: "1.1.0", installing: true });
    const w = mount(UpdateActions);
    expect(w.get("[data-test=update-install]").attributes("disabled")).toBeDefined();
    expect(w.get("[data-test=update-install]").text()).toBe("Installing…");
  });

  it("reports a failed check", async () => {
    updates.value = status();
    invoke.mockRejectedValue(fail("E_UPDATE_CHECK"));
    const w = mount(UpdateActions);
    await w.get("[data-test=update-check]").trigger("click");
    await flushPromises();
    expect(w.get("[data-test=update-error]").text()).toBe(
      "Could not check for updates. Check your connection and try again.",
    );
  });

  it("opens the Store page on Windows, and offers nothing on a build that doesn't update", async () => {
    updates.value = status({ channel: "store" });
    invoke.mockResolvedValue(undefined);
    const w = mount(UpdateActions);
    expect(w.find("[data-test=update-check]").exists()).toBe(false);
    await w.get("[data-test=update-store]").trigger("click");
    await flushPromises();
    expect(calls("update_open_store")).toHaveLength(1);

    updates.value = status({ channel: "none" });
    await flushPromises();
    expect(w.find("[data-test=update-actions]").exists()).toBe(false);
  });
});

describe("following Rust's status", () => {
  it("keeps an event that came before the first read", async () => {
    let resolve!: (s: UpdateStatus) => void;
    const read = { promise: new Promise<UpdateStatus>((r) => (resolve = r)), resolve: (s: UpdateStatus) => resolve(s) };
    invoke.mockImplementation((cmd: string) => (cmd === "update_status" ? read.promise : Promise.resolve()));
    const following = followUpdates();
    await flushPromises();
    // The read was taken before the change the event reports.
    const before = status();
    listeners.get("update-changed")!({ payload: status({ available: "2.0.0" }) });
    read.resolve(before);
    await following;
    expect(updates.value?.available).toBe("2.0.0");
  });

  it("drops a snapshot older than the one shown", async () => {
    invoke.mockImplementation(async () => status());
    await followUpdates();
    const installing = status({ available: "2.0.0", installing: true });
    const failed = status({ available: "2.0.0", installing: false });
    listeners.get("update-changed")!({ payload: failed });
    listeners.get("update-changed")!({ payload: installing });
    expect(updates.value).toEqual(failed);
  });
});

describe("app", () => {
  const boot = (over: { session?: Record<string, unknown>; update?: Partial<UpdateStatus> } = {}) => {
    invoke.mockImplementation(async (cmd: string) => {
      switch (cmd) {
        case "session_status":
          return session(over.session);
        case "update_status":
          return status(over.update);
        case "check_update":
          return emitStatus(status({ ...over.update, available: "1.1.0" }));
        case "settings_get":
          return null;
        case "probe_status":
          return { probe_build: false, hotkeys: [] };
      }
    });
    return mount(App);
  };

  it("offers a newer version until the person puts it off", async () => {
    const w = boot({ update: { available: "1.1.0" } });
    await flushPromises();
    expect(w.get("[data-test=update-available]").text()).toContain("MurmurVault 1.1.0 is available.");
    await w.get("[data-test=update-later]").trigger("click");
    expect(w.find("[data-test=update-available]").exists()).toBe(false);
    // A newer one shows again.
    listeners.get("update-changed")!({ payload: status({ available: "1.2.0" }) });
    await flushPromises();
    expect(w.get("[data-test=update-available]").text()).toContain("MurmurVault 1.2.0 is available.");
  });

  it("on a 426, looks for the update at once and offers it in the notice", async () => {
    const w = boot({ session: { upgradeRequired: true } });
    await flushPromises();
    expect(calls("check_update")).toHaveLength(1);
    const notice = w.get("[data-test=upgrade-required]");
    expect(notice.text()).toContain("This version of the app is no longer supported.");
    expect(notice.find("[data-test=update-install]").exists()).toBe(true);
    // The notice offers it; the banner stays away.
    expect(w.find("[data-test=update-available]").exists()).toBe(false);
  });

  it("on a 426 on Windows, links the Store and checks nothing", async () => {
    const w = boot({ session: { upgradeRequired: true }, update: { channel: "store" } });
    await flushPromises();
    expect(calls("check_update")).toHaveLength(0);
    expect(w.get("[data-test=upgrade-required]").find("[data-test=update-store]").exists()).toBe(true);
  });
});
