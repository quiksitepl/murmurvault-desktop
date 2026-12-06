import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";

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

import UnlockCard from "../src/components/UnlockCard.vue";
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
      syncedAt: null,
      team: null,
    },
  ],
  teamVaults: [],
  teamAvailable: false,
};

const item = {
  id: 7,
  uid: "u7",
  tier: "soft",
  type: "login",
  name: "GitHub",
  createdAt: null,
  updatedAt: null,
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
        return unlocked ? [{ vault: { kind: "private", id: 1 }, item }] : [];
      default:
        return null;
    }
  });
};

beforeEach(() => {
  invoke.mockReset();
  listeners.clear();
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

describe("UnlockCard", () => {
  it("unlocks, lists, searches and locks; the passphrase field is cleared", async () => {
    backend();
    const w = mount(UnlockCard);
    await flushPromises();
    await w.get("[data-test=unlock-select]").trigger("click");
    await flushPromises();

    await w.get("[data-test=unlock-passphrase]").setValue("wrong");
    await w.get("form").trigger("submit");
    await flushPromises();
    expect(w.get("[data-test=unlock-error]").text()).toBe("E_PASSPHRASE_INCORRECT");
    expect((w.get("[data-test=unlock-passphrase]").element as HTMLInputElement).value).toBe("");

    await w.get("[data-test=unlock-passphrase]").setValue("right");
    await w.get("form").trigger("submit");
    await flushPromises();
    expect(w.get("[data-test=unlock-items]").text()).toContain("GitHub");

    await w.get("[data-test=unlock-search]").setValue("git");
    await flushPromises();
    expect(w.get("[data-test=unlock-hits]").text()).toContain("GitHub");

    await w.get("[data-test=unlock-lock]").trigger("click");
    await flushPromises();
    expect(w.find("[data-test=unlock-items]").exists()).toBe(false);
  });

  it("drops a synced vault's hits and asks again", async () => {
    backend();
    const w = mount(UnlockCard);
    await flushPromises();
    await w.get("[data-test=unlock-select]").trigger("click");
    await flushPromises();
    await w.get("[data-test=unlock-passphrase]").setValue("right");
    await w.get("form").trigger("submit");
    await flushPromises();
    await w.get("[data-test=unlock-search]").setValue("git");
    await flushPromises();
    expect(w.get("[data-test=unlock-hits]").text()).toContain("GitHub");
    // Deleted on the web; the sync dropped it.
    const before = invoke.getMockImplementation()!;
    invoke.mockImplementation((cmd: string, args?: Record<string, unknown>) =>
      cmd === "vault_search" ? new Promise(() => {}) : before(cmd, args),
    );
    listeners.get("vaults-changed")?.({ payload: { what: "vault", vault: { kind: "private", id: 1 } } });
    await w.vm.$nextTick();
    expect(w.find("[data-test=unlock-hits]").text()).not.toContain("GitHub");
  });

  it("restarts the idle timer on typing, never on a background sync", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      backend();
      const w = mount(UnlockCard);
      await flushPromises();
      await w.get("[data-test=unlock-select]").trigger("click");
      await flushPromises();
      await w.get("[data-test=unlock-passphrase]").setValue("right");
      await w.get("form").trigger("submit");
      await flushPromises();
      const touches = () => invoke.mock.calls.filter(([c]) => c === "vault_touch").length;
      const before = touches();
      // Syncs every 5 min: none of them is activity.
      for (let i = 0; i < 3; i++) {
        vi.setSystemTime(Date.now() + 5 * 60_000);
        listeners.get("vaults-changed")?.({ payload: { what: "vault", vault: { kind: "private", id: 1 } } });
        await flushPromises();
      }
      expect(touches()).toBe(before);
      vi.setSystemTime(Date.now() + 60_000);
      await w.get("[data-test=unlock-search]").setValue("git");
      await flushPromises();
      expect(touches()).toBe(before + 1);
    } finally {
      vi.useRealTimers();
    }
  });

  it("shows why a vault locked", async () => {
    backend();
    const w = mount(UnlockCard);
    await flushPromises();
    listeners.get("keyring-changed")?.({
      payload: {
        what: "locked",
        vault: { kind: "private", id: 1 },
        reason: "screenLocked",
      },
    });
    await flushPromises();
    expect(w.get("[data-test=unlock-last-lock]").text()).toContain("screenLocked");
  });
});
