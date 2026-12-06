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
});
