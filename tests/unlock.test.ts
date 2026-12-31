import { enableAutoUnmount, flushPromises, mount } from "@vue/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
const listeners = new Map<string, (e: { payload: unknown }) => void>();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => invoke(...args),
}));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (name: string, cb: (e: { payload: unknown }) => void) => {
    listeners.set(name, cb);
    return () => listeners.delete(name);
  }),
}));

import VaultShell from "../src/components/VaultShell.vue";
import { setLocale } from "../src/lib/i18n";
import type { SessionStatus } from "../src/lib/session";
import { createToucher } from "../src/lib/shell";
import { vaultSearch, vaultUnlockPassphrase } from "../src/lib/unlock";
import type { VaultLists } from "../src/lib/vaults";

const lists: VaultLists = {
  vaults: [
    {
      kind: "private",
      id: 1,
      name: "Personal",
      position: 0,
      secretsTotal: 1,
      topEnabled: false,
      autoLockMinutes: 10,
      passkeys: 0,
      syncedAt: null,
      team: null,
    },
  ],
  teamVaults: [
    {
      kind: "team",
      id: 4,
      name: "Shared",
      position: 0,
      secretsTotal: 0,
      topEnabled: false,
      autoLockMinutes: 10,
      passkeys: 0,
      syncedAt: null,
      team: {
        ownerName: "Ada",
        role: "member",
        permission: "edit",
        status: "pending",
        rekeyRequired: false,
        can: null,
      },
    },
  ],
  teamAvailable: true,
};

const status: SessionStatus = {
  revision: 2,
  state: "signedIn",
  me: { id: 1, name: "Ada", email: "ada@example.com", locale: null, has_passkeys: false, features: [] },
  frozenUntil: null,
  upgradeRequired: false,
  signedOutReason: null,
  server: "staging.murmurvault.com",
  signingIn: false,
  wipePending: false,
};

const item = {
  id: 7,
  uid: "u7",
  tier: "soft",
  type: "login",
  name: "GitHub",
  createdAt: null,
  updatedAt: null,
  revision: "r1",
};

/** A fake backend: one vault, unlocked by the passphrase "right". */
const backend = () => {
  let unlocked = false;
  invoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
    switch (cmd) {
      case "vaults_list":
        return lists;
      case "vaults_unlocked":
        return unlocked ? [{ kind: "private", id: 1 }] : [];
      case "vault_items":
        if (!unlocked) throw { code: "E_LOCKED", status: 0, message: null };
        return { items: [item], skipped: 0 };
      case "vault_unlock_passphrase":
        if (args?.passphrase !== "right") throw { code: "E_PASSPHRASE_INCORRECT", status: 0, message: null };
        unlocked = true;
        return null;
      case "vault_lock":
        unlocked = false;
        return null;
      case "vault_search":
        return unlocked && String(args?.query).startsWith("git") ? [{ vault: { kind: "private", id: 1 }, item }] : [];
      case "vault_sync":
        return { synced: true, syncedAt: 1 };
      default:
        return null;
    }
  });
};

// Mounted views listen on the window: none may outlive its test.
enableAutoUnmount(afterEach);
beforeEach(() => {
  invoke.mockReset();
  listeners.clear();
  setLocale("en");
});

const calls = (cmd: string) => invoke.mock.calls.filter(([c]) => c === cmd).map(([, a]) => a);
const lockedEvent = () =>
  listeners.get("keyring-changed")?.({
    payload: { what: "locked", vault: { kind: "private", id: 1 }, reason: "idle" },
  });

describe("unlock wrappers", () => {
  it("send the vault ref and the passphrase to Rust", async () => {
    invoke.mockResolvedValue(null);
    await vaultUnlockPassphrase({ kind: "team", id: 3 }, "pw");
    expect(invoke).toHaveBeenCalledWith("vault_unlock_passphrase", {
      vault: { kind: "team", id: 3 },
      passphrase: "pw",
    });
    invoke.mockResolvedValue([]);
    await vaultSearch("git");
    expect(invoke).toHaveBeenCalledWith("vault_search", {
      query: "git",
      limit: null,
    });
  });
});

describe("VaultShell", () => {
  it("selects the first vault, syncs it, unlocks with the passphrase and clears the field", async () => {
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    expect(w.get("[data-test=vault-title]").text()).toBe("Personal");
    expect(calls("vault_sync")).toContainEqual({ vault: { kind: "private", id: 1 } });

    const field = w.get("[data-test=unlock-passphrase]");
    await field.setValue("wrong");
    await w.get("[data-test=unlock-form]").trigger("submit");
    await flushPromises();
    expect((field.element as HTMLInputElement).value).toBe("");
    expect(w.get("[data-test=error]").text()).toBe("Incorrect passphrase or corrupted vault.");

    await field.setValue("right");
    await w.get("[data-test=unlock-form]").trigger("submit");
    await flushPromises();
    expect(calls("vault_unlock_passphrase").at(-1)).toEqual({ vault: { kind: "private", id: 1 }, passphrase: "right" });
    expect(w.find("[data-test=unlock-form]").exists()).toBe(false);
    expect(w.find("[data-test=error]").exists()).toBe(false);
    expect(w.findAll("[data-test=item-row]").map((r) => r.text())).toEqual([expect.stringContaining("GitHub")]);

    await w.findAll("[data-test=item-row]")[0]!.trigger("click");
    expect(w.get("[data-test=detail]").text()).toContain("GitHub");
    expect(w.get("[data-test=detail]").text()).toContain("Login");
  });

  it("searches every unlocked vault and locks on request", async () => {
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    await w.get("[data-test=unlock-passphrase]").setValue("right");
    await w.get("[data-test=unlock-form]").trigger("submit");
    await flushPromises();

    await w.get("[data-test=search]").setValue("git");
    await flushPromises();
    expect(calls("vault_search").at(-1)).toEqual({ query: "git", limit: 200 });
    expect(w.get("[data-test=item-row]").text()).toContain("Personal");
    await w.get("[data-test=search]").setValue("zzz");
    await flushPromises();
    expect(w.get("[data-test=empty]").text()).toBe("Nothing matches.");

    await w.get("[data-test=lock]").trigger("click");
    lockedEvent();
    await flushPromises();
    expect(w.find("[data-test=unlock-form]").exists()).toBe(true);
    expect(w.find("[data-test=detail] h2").exists()).toBe(false);
  });

  it("lists search hits by name, as the palette does", async () => {
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    await w.get("[data-test=unlock-passphrase]").setValue("right");
    await w.get("[data-test=unlock-form]").trigger("submit");
    await flushPromises();
    const before = invoke.getMockImplementation()!;
    const vault = { kind: "private", id: 1 };
    invoke.mockImplementation((cmd: string, args?: Record<string, unknown>) =>
      cmd === "vault_search"
        ? Promise.resolve([
            { vault, item: { ...item, id: 91, name: "Webmail recovery codes" } },
            { vault, item: { ...item, id: 92, name: "Webmail" } },
          ])
        : before(cmd, args),
    );
    await w.get("[data-test=search]").setValue("web");
    await flushPromises();
    const names = w.findAll("[data-test=item-row]").map((r) => r.text());
    expect(names).toHaveLength(2);
    expect(names[0]).not.toContain("recovery codes");
    expect(names[1]).toContain("Webmail recovery codes");
  });

  it("shows a synced vault's new entry count", async () => {
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    expect(w.get("[data-test=sidebar-vault-private-1]").text()).toMatch(/1$/);
    const before = invoke.getMockImplementation()!;
    invoke.mockImplementation((cmd: string, args?: Record<string, unknown>) =>
      cmd === "vaults_list"
        ? Promise.resolve({ ...lists, vaults: [{ ...lists.vaults[0]!, secretsTotal: 2 }] })
        : before(cmd, args),
    );
    listeners.get("vaults-changed")?.({ payload: { what: "vault", vault: { kind: "private", id: 1 } } });
    await flushPromises();
    expect(w.get("[data-test=sidebar-vault-private-1]").text()).toMatch(/2$/);
  });

  it("doesn't carry a wrong passphrase's error into Settings", async () => {
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    await w.get("[data-test=unlock-passphrase]").setValue("wrong");
    await w.get("[data-test=unlock-form]").trigger("submit");
    await flushPromises();
    expect(w.find("[data-test=error]").exists()).toBe(true);
    await w.get("[data-test=open-settings]").trigger("click");
    await flushPromises();
    expect(w.get("[data-test=settings-page]").text()).not.toContain("Incorrect passphrase");
  });

  it("hides decrypted rows as soon as a lock lands", async () => {
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    await w.get("[data-test=unlock-passphrase]").setValue("right");
    await w.get("[data-test=unlock-form]").trigger("submit");
    await flushPromises();
    await w.findAll("[data-test=item-row]")[0]!.trigger("click");
    // The idle timer fired in Rust.
    await invoke("vault_lock", { vault: { kind: "private", id: 1 } });
    lockedEvent();
    await flushPromises();
    expect(w.find("[data-test=item-row]").exists()).toBe(false);
    expect(w.get("[data-test=detail]").text()).not.toContain("GitHub");
  });

  it("drops a locked vault's search hits at once, before the reload answers", async () => {
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    await w.get("[data-test=unlock-passphrase]").setValue("right");
    await w.get("[data-test=unlock-form]").trigger("submit");
    await flushPromises();
    await w.get("[data-test=search]").setValue("git");
    await flushPromises();
    expect(w.findAll("[data-test=item-row]")).toHaveLength(1);
    // The reload after the lock never answers; the event alone must clear the rows.
    const slow = invoke.getMockImplementation()!;
    invoke.mockImplementation((cmd: string, args?: Record<string, unknown>) =>
      cmd === "vaults_list" || cmd === "vault_search" ? new Promise(() => {}) : slow(cmd, args),
    );
    lockedEvent();
    await w.vm.$nextTick();
    expect(w.find("[data-test=item-row]").exists()).toBe(false);
  });

  it("drops a synced vault's hits until the fresh search answers", async () => {
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    await w.get("[data-test=unlock-passphrase]").setValue("right");
    await w.get("[data-test=unlock-form]").trigger("submit");
    await flushPromises();
    await w.get("[data-test=search]").setValue("git");
    await flushPromises();
    await w.findAll("[data-test=item-row]")[0]!.trigger("click");
    const searches = calls("vault_search").length;
    // The entry was deleted on the web; the sync dropped it.
    const before = invoke.getMockImplementation()!;
    invoke.mockImplementation((cmd: string, args?: Record<string, unknown>) =>
      cmd === "vault_search"
        ? Promise.resolve([])
        : cmd === "vault_items"
          ? Promise.resolve({ items: [], skipped: 0 })
          : before(cmd, args),
    );
    listeners.get("vaults-changed")?.({ payload: { what: "vault", vault: { kind: "private", id: 1 } } });
    await w.vm.$nextTick();
    expect(w.find("[data-test=item-row]").exists()).toBe(false);
    await flushPromises();
    expect(calls("vault_search").length).toBe(searches + 1);
    expect(w.get("[data-test=detail]").text()).not.toContain("GitHub");
  });

  it("hides the synced vault's list and open entry until the fresh list answers", async () => {
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    await w.get("[data-test=unlock-passphrase]").setValue("right");
    await w.get("[data-test=unlock-form]").trigger("submit");
    await flushPromises();
    await w.findAll("[data-test=item-row]")[0]!.trigger("click");
    expect(w.get("[data-test=detail]").text()).toContain("GitHub");
    const answers: Array<(v: unknown) => void> = [];
    const before = invoke.getMockImplementation()!;
    invoke.mockImplementation((cmd: string, args?: Record<string, unknown>) =>
      cmd === "vault_items" ? new Promise((resolve) => answers.push(resolve)) : before(cmd, args),
    );
    const sync = () =>
      listeners.get("vaults-changed")?.({ payload: { what: "vault", vault: { kind: "private", id: 1 } } });
    // Still there after the sync: it comes back once the fresh list holds it.
    sync();
    await w.vm.$nextTick();
    expect(w.find("[data-test=item-row]").exists()).toBe(false);
    expect(w.get("[data-test=detail]").text()).not.toContain("GitHub");
    answers.shift()!({ items: [item], skipped: 0 });
    await flushPromises();
    expect(w.get("[data-test=detail]").text()).toContain("GitHub");
    // Deleted on the web: it never comes back.
    sync();
    await w.vm.$nextTick();
    expect(w.get("[data-test=detail]").text()).not.toContain("GitHub");
    answers.shift()!({ items: [], skipped: 0 });
    await flushPromises();
    expect(w.find("[data-test=item-row]").exists()).toBe(false);
    expect(w.get("[data-test=detail]").text()).not.toContain("GitHub");
  });

  it("reopens the open entry under a replacing unlock", async () => {
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    await w.get("[data-test=unlock-passphrase]").setValue("right");
    await w.get("[data-test=unlock-form]").trigger("submit");
    await flushPromises();
    await w.findAll("[data-test=item-row]")[0]!.trigger("click");
    await flushPromises();
    const reads = calls("vault_entry").length;
    expect(reads).toBeGreaterThan(0);
    // A second unlock replaced the first with no lock between: the view
    // read under the old one (revealed values, answers still out) goes, and
    // the entry is read again under the new one.
    listeners.get("keyring-changed")?.({ payload: { what: "unlocked", vault: { kind: "private", id: 1 } } });
    await flushPromises();
    expect(calls("vault_entry")).toHaveLength(reads + 1);
  });

  it("a list read answered after a lock never shows, even after a re-unlock", async () => {
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    const answers: Array<(v: unknown) => void> = [];
    const before = invoke.getMockImplementation()!;
    invoke.mockImplementation((cmd: string, args?: Record<string, unknown>) =>
      cmd === "vault_items" ? new Promise((resolve) => answers.push(resolve)) : before(cmd, args),
    );
    await w.get("[data-test=unlock-passphrase]").setValue("right");
    await w.get("[data-test=unlock-form]").trigger("submit");
    await flushPromises();
    // The first list read is out; the vault locks and is unlocked again
    // before it answers.
    const stale = answers.shift()!;
    lockedEvent();
    stale({ items: [{ ...item, name: "Stale" }], skipped: 0 });
    await flushPromises();
    listeners.get("keyring-changed")?.({ payload: { what: "unlocked", vault: { kind: "private", id: 1 } } });
    await flushPromises();
    expect(w.text()).not.toContain("Stale");
    // The read asked after the re-unlock is the one that shows.
    for (const answer of answers.splice(0)) answer({ items: [item], skipped: 0 });
    await flushPromises();
    expect(w.findAll("[data-test=item-row]")).toHaveLength(1);
    expect(w.text()).not.toContain("Stale");
  });

  it("a search answered after a lock never shows the locked vault", async () => {
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    await w.get("[data-test=unlock-passphrase]").setValue("right");
    await w.get("[data-test=unlock-form]").trigger("submit");
    await flushPromises();
    // The search goes out with no hit on screen yet; the lock lands first.
    let answer: (v: unknown) => void = () => {};
    const before = invoke.getMockImplementation()!;
    invoke.mockImplementation((cmd: string, args?: Record<string, unknown>) =>
      cmd === "vault_search" ? new Promise((resolve) => (answer = resolve)) : before(cmd, args),
    );
    await w.get("[data-test=search]").setValue("git");
    const late = answer;
    lockedEvent();
    late([{ vault: { kind: "private", id: 1 }, item }]);
    await w.vm.$nextTick();
    expect(w.find("[data-test=item-row]").exists()).toBe(false);
  });

  it("a sync that brings the first match re-runs the search", async () => {
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    await w.get("[data-test=unlock-passphrase]").setValue("right");
    await w.get("[data-test=unlock-form]").trigger("submit");
    await flushPromises();
    await w.get("[data-test=search]").setValue("hub");
    await flushPromises();
    expect(w.find("[data-test=item-row]").exists()).toBe(false);
    const before = invoke.getMockImplementation()!;
    invoke.mockImplementation((cmd: string, args?: Record<string, unknown>) =>
      cmd === "vault_search" ? Promise.resolve([{ vault: { kind: "private", id: 1 }, item }]) : before(cmd, args),
    );
    listeners.get("vaults-changed")?.({ payload: { what: "vault", vault: { kind: "private", id: 1 } } });
    await flushPromises();
    expect(w.findAll("[data-test=item-row]")).toHaveLength(1);
  });

  it("never shows one vault's rows under another while it loads", async () => {
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    await w.get("[data-test=unlock-passphrase]").setValue("right");
    await w.get("[data-test=unlock-form]").trigger("submit");
    await flushPromises();
    expect(w.findAll("[data-test=item-row]")).toHaveLength(1);
    await w.get("[data-test=sidebar-vault-team-4]").trigger("click");
    expect(w.find("[data-test=item-row]").exists()).toBe(false);
  });

  it("does not sync or offer unlock for a pending team membership", async () => {
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    invoke.mockClear();
    await w.get("[data-test=sidebar-vault-team-4]").trigger("click");
    await flushPromises();
    expect(w.get("[data-test=pending]").text()).toContain("Ada still has to confirm your access");
    expect(w.find("[data-test=unlock-form]").exists()).toBe(false);
    expect(calls("vault_sync")).toEqual([]);
  });

  it("lock all goes to Rust", async () => {
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    await w.get("[data-test=unlock-passphrase]").setValue("right");
    await w.get("[data-test=unlock-form]").trigger("submit");
    await flushPromises();
    await w.get("[data-test=lock-all]").trigger("click");
    expect(invoke).toHaveBeenCalledWith("vault_lock_all");
  });
});

describe("activity", () => {
  it("touches every unlocked vault at most every 5 s, also after the clock was set back", () => {
    invoke.mockResolvedValue(null);
    let now = 10_000;
    const touch = createToucher(() => now);
    touch();
    touch();
    now = 14_999;
    touch();
    expect(calls("vaults_touch")).toHaveLength(1);
    now = 15_000;
    touch();
    expect(calls("vaults_touch")).toHaveLength(2);
    now = 1_000;
    touch();
    expect(calls("vaults_touch")).toHaveLength(3);
  });

  it.each(["pointerdown", "keydown", "wheel"])("counts %s anywhere in the main window", async (name) => {
    // Even with the vault on screen locked: others may be open.
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    expect(calls("vaults_touch")).toHaveLength(0);
    document.body.dispatchEvent(new Event(name, { bubbles: true }));
    expect(calls("vaults_touch")).toHaveLength(1);
    w.unmount();
    document.body.dispatchEvent(new Event(name, { bubbles: true }));
    expect(calls("vaults_touch")).toHaveLength(1);
  });

  it("does not count a moving pointer, focus, or changes from Rust", async () => {
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    for (const name of ["pointermove", "mousemove", "mouseover"]) {
      document.body.dispatchEvent(new Event(name, { bubbles: true }));
    }
    window.dispatchEvent(new Event("focus"));
    listeners.get("vaults-changed")?.({ payload: { what: "vault", vault: { kind: "private", id: 1 } } });
    await flushPromises();
    expect(calls("vaults_touch")).toHaveLength(0);
    w.unmount();
  });
});

describe("passkey and quick unlock", () => {
  /**
   * The fake backend with a linked passkey and quick unlock (Touch ID)
   * available. `quickOn` starts the vault enrolled; `quickFails` makes the
   * next quick unlock answer that code (stale/invalidated drop the enrolment).
   */
  const nativeBackend = (opts: { quickOn?: boolean; quickFails?: string } = {}) => {
    let unlocked = false;
    let enrolled = !!opts.quickOn;
    let fails = opts.quickFails;
    const withPasskey: VaultLists = { ...lists, vaults: [{ ...lists.vaults[0]!, passkeys: 1 }] };
    invoke.mockImplementation(async (cmd: string) => {
      switch (cmd) {
        case "vaults_list":
          return withPasskey;
        case "vaults_unlocked":
          return unlocked ? [{ kind: "private", id: 1 }] : [];
        case "vault_items":
          if (!unlocked) throw { code: "E_LOCKED", status: 0, message: null };
          return { items: [item], skipped: 0 };
        case "vault_unlock_passkey":
          unlocked = true;
          return null;
        case "quick_unlock_status":
          return { method: "touchId", available: true, enrolled: enrolled ? [{ kind: "private", id: 1 }] : [] };
        case "vault_unlock_quick":
          if (fails) {
            const code = fails;
            fails = undefined;
            if (code === "E_QUICK_STALE" || code === "E_QUICK_INVALIDATED") enrolled = false;
            throw { code, status: 0, message: null };
          }
          unlocked = true;
          return null;
        case "vault_quick_unlock_enable":
          enrolled = true;
          return null;
        case "vault_quick_unlock_disable":
          enrolled = false;
          return null;
        case "vault_lock":
          unlocked = false;
          return null;
        case "vault_sync":
          return { synced: true, syncedAt: 1 };
        default:
          return null;
      }
    });
  };

  it("unlocks with a passkey, then offers Touch ID and turns it on", async () => {
    nativeBackend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    expect(w.find("[data-test=unlock-quick]").exists()).toBe(false);
    await w.get("[data-test=unlock-passkey]").trigger("click");
    await flushPromises();
    expect(calls("vault_unlock_passkey")).toEqual([{ vault: { kind: "private", id: 1 } }]);
    expect(w.findAll("[data-test=item-row]")).toHaveLength(1);

    expect(w.get("[data-test=quick-row]").text()).toContain("Unlock this vault with Touch ID next time?");
    await w.get("[data-test=quick-on]").trigger("click");
    await flushPromises();
    expect(calls("vault_quick_unlock_enable")).toEqual([
      { vault: { kind: "private", id: 1 }, prompt: "turn on Touch ID for the vault “Personal”" },
    ]);
    expect(w.get("[data-test=quick-row]").text()).toContain("Touch ID unlock is on for this vault on this computer.");
  });

  it("“Not now” keeps the offer away for the vault; it can still be turned on", async () => {
    nativeBackend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    await w.get("[data-test=unlock-passkey]").trigger("click");
    await flushPromises();
    await w.get("[data-test=quick-not-now]").trigger("click");
    expect(w.get("[data-test=quick-row]").text()).toContain("Touch ID unlock is off for this vault.");
    await w.get("[data-test=quick-toggle]").trigger("click");
    await flushPromises();
    expect(calls("vault_quick_unlock_enable")).toHaveLength(1);
  });

  it("unlocks with Touch ID when it is on, and turns it off from the locked screen", async () => {
    nativeBackend({ quickOn: true });
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    expect(w.get("[data-test=unlock-quick]").text()).toBe("Unlock with Touch ID");
    await w.get("[data-test=quick-off]").trigger("click");
    await flushPromises();
    expect(calls("vault_quick_unlock_disable")).toEqual([{ vault: { kind: "private", id: 1 } }]);
    expect(w.find("[data-test=unlock-quick]").exists()).toBe(false);
  });

  it("a stale enrolment is gone after the failed try, with its reason shown", async () => {
    nativeBackend({ quickOn: true, quickFails: "E_QUICK_STALE" });
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    await w.get("[data-test=unlock-quick]").trigger("click");
    await flushPromises();
    expect(calls("vault_unlock_quick")).toEqual([
      { vault: { kind: "private", id: 1 }, prompt: "unlock the vault “Personal”", opening: null },
    ]);
    expect(w.get("[data-test=error]").text()).toBe(
      "This vault changed since quick unlock was set up. Unlock another way and turn it on again.",
    );
    expect(w.find("[data-test=unlock-quick]").exists()).toBe(false);
    expect(w.find("[data-test=unlock-form]").exists()).toBe(true);
  });

  it("offers no passkey button for a vault without passkeys", async () => {
    backend();
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    expect(w.find("[data-test=unlock-passkey]").exists()).toBe(false);
    expect(w.find("[data-test=quick-row]").exists()).toBe(false);
  });
});
