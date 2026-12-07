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

import VaultShell from "../src/components/VaultShell.vue";
import type { SessionStatus } from "../src/lib/session";
import { type VaultLists, type VaultSummary, vaultSync } from "../src/lib/vaults";

const row = (over: Partial<VaultSummary>): VaultSummary => ({
  kind: "private",
  id: 1,
  name: "Personal",
  position: 0,
  secretsTotal: 3,
  topEnabled: false,
  autoLockMinutes: 10,
  passkeys: 0,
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

const status: SessionStatus = {
  revision: 2,
  state: "signedIn",
  me: null,
  frozenUntil: null,
  upgradeRequired: false,
  signedOutReason: null,
  server: "staging.murmurvault.com",
  signingIn: false,
  wipePending: false,
};

/** Answers `vaults_list` from `read`, everything else plainly. */
const backend = (read: () => Promise<VaultLists> | VaultLists, sync: () => unknown = () => ({ synced: true })) =>
  invoke.mockImplementation(async (cmd: string) => {
    if (cmd === "vaults_list") return read();
    if (cmd === "vaults_unlocked") return [];
    if (cmd === "vault_sync") return sync();
    return null;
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

describe("VaultShell lists", () => {
  it("lists private and team vaults, and drops team vaults when the server has them off", async () => {
    backend(() => lists());
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    expect(w.find("[data-test=sidebar-vault-private-1]").exists()).toBe(true);
    expect(w.get("[data-test=sidebar-vault-team-1]").text()).toContain("Ada");

    backend(() => lists({ teamAvailable: false }));
    listeners.get("vaults-changed")?.({ payload: { what: "lists" } });
    await flushPromises();
    expect(w.find("[data-test=sidebar-vault-team-1]").exists()).toBe(false);
  });

  it("never lets an older list read replace a newer one", async () => {
    backend(() => lists());
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    let first: (v: VaultLists) => void = () => {};
    let second: (v: VaultLists) => void = () => {};
    let n = 0;
    backend(() => new Promise<VaultLists>((resolve) => (n++ === 0 ? (first = resolve) : (second = resolve))));
    listeners.get("vaults-changed")?.({ payload: { what: "lists" } });
    listeners.get("vaults-changed")?.({ payload: { what: "lists" } });
    await flushPromises();
    // The newer read (vault removed) answers first, the older one last.
    second(lists({ vaults: [], teamVaults: [] }));
    await flushPromises();
    first(lists());
    await flushPromises();
    expect(w.find("[data-test=sidebar-vault-private-1]").exists()).toBe(false);
    expect(w.find("[data-test=no-vaults]").exists()).toBe(true);
  });

  it("never shows the failure of a list read a newer one overtook", async () => {
    backend(() => lists());
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    let failFirst: (e: unknown) => void = () => {};
    let n = 0;
    backend(() =>
      n++ === 0 ? new Promise<VaultLists>((_, reject) => (failFirst = reject)) : Promise.resolve(lists()),
    );
    listeners.get("vaults-changed")?.({ payload: { what: "lists" } });
    listeners.get("vaults-changed")?.({ payload: { what: "lists" } });
    await flushPromises();
    failFirst({ code: "E_NETWORK", status: 0, message: null });
    await flushPromises();
    expect(w.find("[data-test=error]").exists()).toBe(false);
  });

  it("selects the next vault when the selected one goes away", async () => {
    backend(() => lists());
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    expect(w.get("[data-test=vault-title]").text()).toBe("Personal");
    backend(() => lists({ vaults: [] }));
    listeners.get("vaults-changed")?.({ payload: { what: "lists" } });
    await flushPromises();
    expect(w.get("[data-test=vault-title]").text()).toBe("Shared");
    // The vault picked in its place syncs, as a click would.
    const syncs = invoke.mock.calls.filter(([cmd]) => cmd === "vault_sync").map(([, a]) => a);
    expect(syncs).toContainEqual({ vault: { kind: "team", id: 1 } });
  });

  it("syncs a vault selected while another vault's sync is still out", async () => {
    const held: Array<() => void> = [];
    backend(
      () => lists(),
      () => new Promise((resolve) => held.push(() => resolve({ synced: true }))),
    );
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    const syncs = () => invoke.mock.calls.filter(([cmd]) => cmd === "vault_sync").map(([, a]) => a);
    expect(syncs()).toEqual([{ vault: { kind: "private", id: 1 } }]);

    await w.get("[data-test=sidebar-vault-team-1]").trigger("click");
    await flushPromises();
    expect(syncs()).toEqual([{ vault: { kind: "private", id: 1 } }, { vault: { kind: "team", id: 1 } }]);

    // Back to the first vault while its sync is still out: not asked twice.
    await w.get("[data-test=sidebar-vault-private-1]").trigger("click");
    await flushPromises();
    expect(syncs()).toHaveLength(2);
    held.forEach((done) => done());
    await flushPromises();
  });

  it("syncs a selected invitation once it turns active", async () => {
    const invited = (status: "pending" | "active") =>
      lists({
        vaults: [],
        teamVaults: [
          row({
            kind: "team",
            id: 1,
            name: "Shared",
            team: { ownerName: "Ada", role: "member", permission: "edit", status, rekeyRequired: false, can: null },
          }),
        ],
      });
    backend(() => invited("pending"));
    mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    const syncs = () => invoke.mock.calls.filter(([cmd]) => cmd === "vault_sync");
    expect(syncs()).toHaveLength(0);

    backend(() => invited("active"));
    listeners.get("vaults-changed")?.({ payload: { what: "lists" } });
    await flushPromises();
    expect(syncs().map(([, a]) => a)).toEqual([{ vault: { kind: "team", id: 1 } }]);
  });

  it("shows a failed sync by its meaning", async () => {
    backend(
      () => lists({ teamVaults: [] }),
      () => {
        throw { code: "E_NOT_FOUND", status: 404, message: null };
      },
    );
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    expect(w.get("[data-test=error]").text()).toBe("That no longer exists.");
  });
});
