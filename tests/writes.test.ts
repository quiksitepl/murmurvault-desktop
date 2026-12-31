import { enableAutoUnmount, flushPromises, mount } from "@vue/test-utils";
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

import DeleteEntryDialog from "../src/components/DeleteEntryDialog.vue";
import EntryDetail from "../src/components/EntryDetail.vue";
import EntryEditor from "../src/components/EntryEditor.vue";
import VaultShell from "../src/components/VaultShell.vue";
import { setLocale } from "../src/lib/i18n";
import type { SessionStatus } from "../src/lib/session";
import type { Item } from "../src/lib/unlock";
import type { TeamCan, VaultLists, VaultSummary } from "../src/lib/vaults";
import { type EditForm, writeErrorMessage } from "../src/lib/writes";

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
const form: EditForm = {
  tier: "soft",
  type: "login",
  name: "GitHub",
  revision: "c1",
  unlock: 5,
  fields: [
    { key: "username", secret: false, value: "ada" },
    { key: "password", secret: true, value: "hunter2" },
    { key: "url", secret: false, value: "" },
    { key: "notes", secret: false, value: "" },
  ],
};
const fail = (code: string, status = 0, message: string | null = null) => ({ code, status, message });

const calls = (cmd: string) => invoke.mock.calls.filter(([c]) => c === cmd).map(([, a]) => a);

// Mounted views listen on the window: none may outlive its test.
enableAutoUnmount(afterEach);
beforeEach(() => {
  invoke.mockReset();
  listeners.clear();
  setLocale("en");
});

describe("EntryEditor", () => {
  it("creates an entry of the chosen type with one uid for every attempt", async () => {
    let attempts = 0;
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_entry_new_uid") return "uid-1";
      if (cmd === "vault_entry_create") {
        if (++attempts === 1) throw fail("E_TIMEOUT");
        return { id: 42, synced: true };
      }
      return null;
    });
    const w = mount(EntryEditor, { props: { vault } });
    await flushPromises();

    // Typed values follow the type where both have the field.
    await w.get("[data-test=type-api_key]").trigger("click");
    await w.get("[data-test=editor-input-notes]").setValue("n");
    await w.get("[data-test=type-login]").trigger("click");
    expect((w.get("[data-test=editor-input-notes]").element as HTMLTextAreaElement).value).toBe("n");

    // A name is required before anything goes to Rust.
    await w.get("[data-test=editor]").trigger("submit");
    expect(w.text()).toContain("Give the secret a name.");
    expect(calls("vault_entry_create")).toEqual([]);

    await w.get("[data-test=editor-name]").setValue("GitHub");
    await w.get("[data-test=editor-input-password]").setValue("pw");
    // Masked until shown.
    expect(w.get("[data-test=editor-input-password]").attributes("type")).toBe("password");
    await w.get("[data-test=editor-show-password]").trigger("click");
    expect(w.get("[data-test=editor-input-password]").attributes("type")).toBe("text");

    await w.get("[data-test=editor]").trigger("submit");
    await flushPromises();
    expect(w.get("[data-test=editor-error]").text()).toBe(
      "murmurvault did not answer in time. Try again; nothing is saved twice.",
    );
    await w.get("[data-test=editor]").trigger("submit");
    await flushPromises();
    const draft = { name: "GitHub", fields: { username: "", password: "pw", url: "", notes: "n" } };
    expect(calls("vault_entry_create")).toEqual([
      { vault, uid: "uid-1", kind: "login", top: false, draft },
      { vault, uid: "uid-1", kind: "login", top: false, draft },
    ]);
    expect(calls("vault_entry_new_uid")).toHaveLength(1);
    expect(w.emitted("saved")).toEqual([[42, true]]);
  });

  it("edits an entry read at its revision, under the unlock the form came with", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_entry_edit_form") return form;
      if (cmd === "vault_entry_update") return { id: 7, synced: true };
      return null;
    });
    const w = mount(EntryEditor, { props: { vault, item } });
    await flushPromises();
    expect(calls("vault_entry_edit_form")).toEqual([{ vault, id: 7, revision: "r1" }]);
    // No type choice on an edit.
    expect(w.find("[data-test=type-login]").exists()).toBe(false);
    expect((w.get("[data-test=editor-input-password]").element as HTMLInputElement).value).toBe("hunter2");

    await w.get("[data-test=editor-input-password]").setValue("new");
    await w.get("[data-test=editor]").trigger("submit");
    await flushPromises();
    expect(calls("vault_entry_update")).toEqual([
      {
        vault,
        id: 7,
        revision: "c1",
        unlock: 5,
        draft: { name: "GitHub", fields: { username: "ada", password: "new", url: "", notes: "" } },
      },
    ]);
    expect(w.emitted("saved")).toEqual([[7, true]]);
  });

  it("renames a top entry only", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_entry_edit_form") return { tier: "top", type: "login", name: "Bank", revision: "c2", unlock: 2, fields: [] };
      if (cmd === "vault_entry_update") return { id: 7, synced: true };
      return null;
    });
    const w = mount(EntryEditor, { props: { vault, item: { ...item, tier: "top" } } });
    await flushPromises();
    expect(w.find("[data-test=top-rename]").exists()).toBe(true);
    await w.get("[data-test=editor-name]").setValue("Bank 2");
    await w.get("[data-test=editor]").trigger("submit");
    await flushPromises();
    expect(calls("vault_entry_update")[0]).toMatchObject({ unlock: 2, draft: { name: "Bank 2", fields: {} } });
  });

  it("asks before dropping typed changes, and says why a save was refused", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_entry_edit_form") return form;
      if (cmd === "vault_entry_update") throw fail("E_NETWORK");
      return null;
    });
    const w = mount(EntryEditor, { props: { vault, item } });
    await flushPromises();
    // Nothing typed: leaves at once.
    await w.get("[data-test=editor-cancel]").trigger("click");
    expect(w.emitted("close")).toHaveLength(1);

    await w.get("[data-test=editor-name]").setValue("Changed");
    await w.get("[data-test=editor]").trigger("submit");
    await flushPromises();
    expect(w.get("[data-test=editor-error]").text()).toBe(
      "You are offline. Saving and deleting need a connection. Try again when you are online.",
    );
    await w.get("[data-test=editor-cancel]").trigger("click");
    expect(w.emitted("close")).toHaveLength(1);
    await w.get("[data-test=discard-no]").trigger("click");
    expect(w.find("[data-test=discard]").exists()).toBe(false);
    await w.get("[data-test=editor-cancel]").trigger("click");
    await w.get("[data-test=discard-yes]").trigger("click");
    expect(w.emitted("close")).toHaveLength(2);
  });

  it("shows no form when the entry can't be read for editing", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_entry_edit_form") throw fail("E_RECORD_UNSUPPORTED");
      return null;
    });
    const w = mount(EntryEditor, { props: { vault, item } });
    await flushPromises();
    expect(w.get("[data-test=editor-error]").text()).toBe(
      "This entry has content the app can't edit safely. Edit it on the web.",
    );
    expect(w.find("[data-test=editor-name]").exists()).toBe(false);
    expect(w.get("[data-test=editor-save]").attributes("disabled")).toBeDefined();
  });
});

describe("EntryEditor lock warning", () => {
  /** Rust's idle timer, on the fake clock. */
  let touchedAt: number;
  let limitMs: number;
  let locked: boolean;
  const warning = "[data-test=lock-warning]";

  beforeEach(() => {
    vi.useFakeTimers();
    touchedAt = Date.now();
    limitMs = 10 * 60_000;
    locked = false;
    invoke.mockImplementation(async (cmd: string) => {
      switch (cmd) {
        case "vault_entry_edit_form":
          return form;
        case "vaults_touch":
          touchedAt = Date.now();
          return null;
        case "vault_idle_left":
          return locked ? null : { leftMs: Math.max(0, limitMs - (Date.now() - touchedAt)), limitMs };
        default:
          return null;
      }
    });
  });
  afterEach(() => {
    vi.useRealTimers();
  });
  const editor = async () => {
    const w = mount(EntryEditor, { props: { vault, item } });
    await vi.advanceTimersByTimeAsync(0);
    return w;
  };

  it("warns about a minute before the lock when something was typed; Stay unlocked is activity", async () => {
    const w = await editor();
    await w.get("[data-test=editor-name]").setValue("Renamed");
    await vi.advanceTimersByTimeAsync(9 * 60_000 - 2_000);
    expect(w.find(warning).exists()).toBe(false);
    // Watching the time is not activity.
    expect(calls("vaults_touch")).toHaveLength(0);
    await vi.advanceTimersByTimeAsync(3_000);
    expect(w.get(warning).text()).toContain("Locking soon");
    expect(w.get(warning).attributes("role")).toBe("alert");

    await w.get("[data-test=stay-unlocked]").trigger("click");
    await vi.advanceTimersByTimeAsync(0);
    expect(calls("vaults_touch")).toHaveLength(1);
    expect(w.find(warning).exists()).toBe(false);
    expect((w.get("[data-test=editor-name]").element as HTMLInputElement).value).toBe("Renamed");
    // Not saved by it, and warned again next time.
    expect(calls("vault_entry_update")).toHaveLength(0);
    await vi.advanceTimersByTimeAsync(9 * 60_000 + 1_000);
    expect(w.find(warning).exists()).toBe(true);
    w.unmount();
  });

  it("warns at half of a one-minute limit", async () => {
    limitMs = 60_000;
    const w = await editor();
    await w.get("[data-test=editor-name]").setValue("Renamed");
    await vi.advanceTimersByTimeAsync(29_000);
    expect(w.find(warning).exists()).toBe(false);
    await vi.advanceTimersByTimeAsync(2_000);
    expect(w.find(warning).exists()).toBe(true);
    w.unmount();
  });

  it("stays away with nothing typed, and leaves when input elsewhere restarted the timer", async () => {
    const w = await editor();
    await vi.advanceTimersByTimeAsync(9.5 * 60_000);
    expect(w.find(warning).exists()).toBe(false);
    await w.get("[data-test=editor-name]").setValue("Renamed");
    await vi.advanceTimersByTimeAsync(1_000);
    expect(w.find(warning).exists()).toBe(true);
    // The palette was used.
    touchedAt = Date.now();
    await vi.advanceTimersByTimeAsync(1_000);
    expect(w.find(warning).exists()).toBe(false);
    w.unmount();
  });

  it("asks at once when the window is back, and stops with the lock or the editor", async () => {
    const w = await editor();
    await w.get("[data-test=editor-name]").setValue("Renamed");
    // A hidden window's timers stood still.
    touchedAt = Date.now() - 9.5 * 60_000;
    window.dispatchEvent(new Event("focus"));
    await vi.advanceTimersByTimeAsync(0);
    expect(w.find(warning).exists()).toBe(true);
    locked = true;
    await vi.advanceTimersByTimeAsync(1_000);
    expect(w.find(warning).exists()).toBe(false);
    const asked = calls("vault_idle_left").length;
    await vi.advanceTimersByTimeAsync(60_000);
    expect(calls("vault_idle_left")).toHaveLength(asked);
    w.unmount();
    window.dispatchEvent(new Event("focus"));
    expect(calls("vault_idle_left")).toHaveLength(asked);
  });
});

describe("DeleteEntryDialog", () => {
  it("confirms with the passphrase, and with Touch ID when it is on", async () => {
    invoke.mockImplementation(async (cmd: string, args: { confirm?: { passphrase?: string } }) => {
      if (cmd === "vault_entry_delete" && args.confirm?.passphrase === "wrong") throw fail("E_PASSPHRASE_INCORRECT");
      return { id: 7, synced: true };
    });
    const w = mount(DeleteEntryDialog, {
      props: { vault, item, team: false, quickMethod: null },
      attachTo: document.body,
    });
    expect(document.body.textContent).toContain("It is removed from the server and from every device.");
    expect(document.querySelector("[data-test=delete-quick]")).toBeNull();
    const field = document.querySelector<HTMLInputElement>("[data-test=delete-passphrase]")!;
    field.value = "wrong";
    field.dispatchEvent(new Event("input"));
    await flushPromises();
    document.querySelector("[data-test=delete-form]")!.dispatchEvent(new Event("submit"));
    await flushPromises();
    expect(field.value).toBe("");
    expect(document.querySelector("[data-test=delete-error]")?.textContent).toBe(
      "Incorrect passphrase or corrupted vault.",
    );
    expect(w.emitted("deleted")).toBeUndefined();
    w.unmount();

    const team = mount(DeleteEntryDialog, {
      props: { vault: { kind: "team", id: 4 }, item, team: true, quickMethod: "Touch ID" },
      attachTo: document.body,
    });
    expect(document.body.textContent).toContain("It is removed for everyone with access to this vault");
    document.querySelector<HTMLButtonElement>("[data-test=delete-quick]")!.click();
    await flushPromises();
    expect(calls("vault_entry_delete").at(-1)).toEqual({
      vault: { kind: "team", id: 4 },
      id: 7,
      revision: "r1",
      confirm: { method: "quick", prompt: "delete “GitHub”" },
    });
    expect(team.emitted("deleted")).toHaveLength(1);
    team.unmount();
  });

  it("closes on Escape", async () => {
    const w = mount(DeleteEntryDialog, { props: { vault, item, team: false, quickMethod: null }, attachTo: document.body });
    window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
    expect(w.emitted("close")).toHaveLength(1);
    w.unmount();
  });
});

describe("EntryDetail", () => {
  it("offers edit and delete only when allowed", async () => {
    invoke.mockResolvedValue({ id: 7, tier: "soft", type: "login", name: "GitHub", revision: "r1", unlock: 5, fields: [] });
    const props = { vault, item, vaultName: "Personal", updated: null };
    const none = mount(EntryDetail, { props });
    expect(none.find("[data-test=edit]").exists()).toBe(false);
    expect(none.find("[data-test=delete]").exists()).toBe(false);
    const both = mount(EntryDetail, { props: { ...props, canEdit: true, canDelete: true } });
    await both.get("[data-test=edit]").trigger("click");
    await both.get("[data-test=delete]").trigger("click");
    expect(both.emitted("edit")).toHaveLength(1);
    expect(both.emitted("delete")).toHaveLength(1);
  });
});

describe("writeErrorMessage", () => {
  it("speaks of the write, and passes on the server's own refusal", () => {
    expect(writeErrorMessage(fail("E_TEAM_KEYS_CHANGED"))).toBe(
      "The vault keys or who can access this entry changed. The vault was reloaded; try again.",
    );
    expect(writeErrorMessage(fail("E_NOT_FOUND", 404))).toBe("This secret was deleted on another device.");
    expect(writeErrorMessage(fail("E_VALIDATION", 422, "The uid has already been taken."))).toBe(
      "The uid has already been taken.",
    );
    expect(writeErrorMessage(fail("E_VALIDATION"))).toBe(
      "The app could not prepare this secret for saving. Nothing was sent.",
    );
  });
});

describe("VaultShell writes", () => {
  const summary = (over: Partial<VaultSummary>): VaultSummary => ({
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
    ...over,
  });
  const team = (can: TeamCan) =>
    summary({
      kind: "team",
      id: 4,
      name: "Shared",
      team: { ownerName: "Ada", role: "member", permission: "view", status: "active", rekeyRequired: false, can },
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

  const backend = (lists: VaultLists) =>
    invoke.mockImplementation(async (cmd: string) => {
      switch (cmd) {
        case "vaults_list":
          return lists;
        case "vaults_unlocked":
          return [...lists.vaults, ...lists.teamVaults].map((v) => ({ kind: v.kind, id: v.id }));
        case "vault_items":
          return { items: [item], skipped: 0 };
        case "vault_entry":
          return { id: 7, tier: "soft", type: "login", name: "GitHub", revision: "r1", unlock: 5, fields: [] };
        case "vault_entry_edit_form":
          return form;
        case "vault_entry_new_uid":
          return "uid-1";
        case "vault_entry_create":
          return { id: 9, synced: false };
        case "vault_sync":
          return { synced: true, syncedAt: 1 };
        default:
          return null;
      }
    });

  it("creates in a Private vault and closes the editor when the vault locks", async () => {
    backend({ vaults: [summary({})], teamVaults: [], teamAvailable: true });
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    await w.get("[data-test=new-entry]").trigger("click");
    await flushPromises();
    await w.get("[data-test=editor-name]").setValue("New one");
    await w.get("[data-test=editor]").trigger("submit");
    await flushPromises();
    expect(calls("vault_entry_create")).toHaveLength(1);
    // Not in the list yet: said so until the vault's sync brings it.
    expect(w.get("[data-test=saved-notice]").text()).toBe("Saved. It shows here once the vault has synced.");

    await w.get("[data-test=new-entry]").trigger("click");
    await flushPromises();
    expect(w.find("[data-test=editor]").exists()).toBe(true);
    listeners.get("keyring-changed")?.({ payload: { what: "locked", vault, reason: "idle" } });
    await flushPromises();
    expect(w.find("[data-test=editor]").exists()).toBe(false);
  });

  it("follows team.can: no new, edit or delete for a viewer", async () => {
    backend({
      vaults: [],
      teamVaults: [team({ create: false, edit: false, delete: false, manageAccess: false })],
      teamAvailable: true,
    });
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    expect(w.find("[data-test=new-entry]").exists()).toBe(false);
    await w.get("[data-test=item-row]").trigger("click");
    await flushPromises();
    expect(w.find("[data-test=edit]").exists()).toBe(false);
    expect(w.find("[data-test=delete]").exists()).toBe(false);
  });

  it("lets an editor edit, and asks before leaving typed changes for another entry", async () => {
    backend({
      vaults: [],
      teamVaults: [team({ create: false, edit: true, delete: false, manageAccess: false })],
      teamAvailable: true,
    });
    const w = mount(VaultShell, { props: { status, probe: false } });
    await flushPromises();
    expect(w.find("[data-test=new-entry]").exists()).toBe(false);
    await w.get("[data-test=item-row]").trigger("click");
    await flushPromises();
    expect(w.find("[data-test=delete]").exists()).toBe(false);
    await w.get("[data-test=edit]").trigger("click");
    await flushPromises();
    expect(calls("vault_entry_edit_form")).toEqual([{ vault: { kind: "team", id: 4 }, id: 7, revision: "r1" }]);
    await w.get("[data-test=editor-name]").setValue("Renamed");
    await w.get("[data-test=item-row]").trigger("click");
    expect(w.find("[data-test=discard]").exists()).toBe(true);
    await w.get("[data-test=discard-yes]").trigger("click");
    await flushPromises();
    expect(w.find("[data-test=editor]").exists()).toBe(false);
    expect(w.find("[data-test=edit]").exists()).toBe(true);
  });
});
