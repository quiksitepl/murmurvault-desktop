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

import VaultsCard from "../src/components/VaultsCard.vue";
import { type VaultLists, type VaultSummary, vaultSync } from "../src/lib/vaults";

const row = (over: Partial<VaultSummary>): VaultSummary => ({
  kind: "private",
  id: 1,
  name: "Personal",
  position: 0,
  secretsTotal: 3,
  topEnabled: false,
  autoLockMinutes: 10,
  syncedAt: null,
  team: null,
  ...over,
});

const lists = (over: Partial<VaultLists> = {}): VaultLists => ({
  vaults: [row({})],
  teamVaults: [
    row({
      kind: "team",
      id: 1,
      name: "Shared",
      team: { ownerName: "Ada", role: "member", permission: "edit", status: "active", rekeyRequired: false, can: null },
    }),
  ],
  teamAvailable: true,
  ...over,
});

beforeEach(() => {
  invoke.mockReset();
  listeners.clear();
});

describe("vault wrappers", () => {
  it("send a kind + id ref", async () => {
    invoke.mockResolvedValue({ synced: true, syncedAt: 5 });
    await vaultSync({ kind: "team", id: 4 });
    expect(invoke).toHaveBeenCalledWith("vault_sync", { vault: { kind: "team", id: 4 } });
  });
});

describe("VaultsCard", () => {
  it("lists cached vaults and hides team vaults when the server has them off", async () => {
    invoke.mockResolvedValue(lists());
    const w = mount(VaultsCard);
    await flushPromises();
    expect(w.findAll("[data-test=vault-row]")).toHaveLength(1);
    expect(w.findAll("[data-test=team-vault-row]")).toHaveLength(1);
    expect(w.text()).toContain("Ada");

    invoke.mockResolvedValue(lists({ teamAvailable: false }));
    listeners.get("vaults-changed")?.({ payload: { what: "lists" } });
    await flushPromises();
    expect(w.findAll("[data-test=team-vault-row]")).toHaveLength(0);
  });

  it("syncs a team vault by kind and shows errors by code", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_sync") throw { code: "E_NOT_FOUND", status: 404, message: null };
      return lists();
    });
    const w = mount(VaultsCard);
    await flushPromises();
    await w.get("[data-test=team-vault-row] button").trigger("click");
    await flushPromises();
    expect(invoke).toHaveBeenCalledWith("vault_sync", { vault: { kind: "team", id: 1 } });
    expect(w.get("[data-test=vaults-error]").text()).toBe("E_NOT_FOUND (HTTP 404)");
  });

  it("never lets an older list read replace a newer one", async () => {
    invoke.mockResolvedValue(lists());
    const w = mount(VaultsCard);
    await flushPromises();
    let first: (v: VaultLists) => void = () => {};
    let second: (v: VaultLists) => void = () => {};
    invoke
      .mockImplementationOnce(() => new Promise((resolve) => (first = resolve)))
      .mockImplementationOnce(() => new Promise((resolve) => (second = resolve)));
    listeners.get("vaults-changed")?.({ payload: { what: "lists" } });
    listeners.get("vaults-changed")?.({ payload: { what: "lists" } });
    await flushPromises();
    // The newer read (vault removed) answers first, the older one last.
    second(lists({ vaults: [], teamVaults: [] }));
    await flushPromises();
    first(lists());
    await flushPromises();
    expect(w.findAll("[data-test=vault-row]")).toHaveLength(0);
  });

  it("drops the previous account's lists on a session change, including late answers", async () => {
    invoke.mockResolvedValue(lists());
    const w = mount(VaultsCard);
    await flushPromises();
    expect(w.findAll("[data-test=vault-row]")).toHaveLength(1);

    // A refresh sent before sign-out answers after it.
    let answer: (v: VaultLists) => void = () => {};
    invoke.mockImplementation(() => new Promise((resolve) => (answer = resolve)));
    listeners.get("vaults-changed")?.({ payload: { what: "lists" } });
    listeners.get("session-changed")?.({ payload: { state: "signedOut", revision: 3 } });
    await flushPromises();
    expect(w.findAll("[data-test=vault-row]")).toHaveLength(0);
    answer(lists());
    await flushPromises();
    expect(w.findAll("[data-test=vault-row]")).toHaveLength(0);

    // Signing in again loads the new account's lists.
    invoke.mockResolvedValue(lists({ vaults: [row({ id: 9, name: "Other" })], teamVaults: [] }));
    listeners.get("session-changed")?.({ payload: { state: "signedIn", revision: 4 } });
    await flushPromises();
    expect(w.text()).toContain("Other");
    expect(w.text()).not.toContain("Personal");

    // A late event from before the sign-in changes nothing.
    listeners.get("session-changed")?.({ payload: { state: "signedOut", revision: 3 } });
    await flushPromises();
    expect(w.text()).toContain("Other");
  });
});
