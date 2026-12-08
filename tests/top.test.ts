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

import EntryDetail from "../src/components/EntryDetail.vue";
import EntryEditor from "../src/components/EntryEditor.vue";
import TopReveal from "../src/components/TopReveal.vue";
import type { Entry } from "../src/lib/entries";
import { setLocale } from "../src/lib/i18n";
import { formatCountdown, type TopStatus } from "../src/lib/top";
import type { Item } from "../src/lib/unlock";

const vault = { kind: "private" as const, id: 1 };
const item: Item = {
  id: 9,
  uid: "u9",
  tier: "top",
  type: "login",
  name: "Bank",
  createdAt: null,
  updatedAt: null,
  revision: "r9",
};
const status = (over: Partial<TopStatus> = {}): TopStatus => ({
  holders: true,
  shared: true,
  window: null,
  canCreate: false,
  ...over,
});
const fail = (code: string) => ({ code, status: 0, message: null });
const calls = (cmd: string) => invoke.mock.calls.filter(([c]) => c === cmd).map(([, a]) => a);

beforeEach(() => {
  invoke.mockReset();
  listeners.clear();
  setLocale("en");
});
afterEach(() => vi.useRealTimers());

describe("TopReveal", () => {
  it("emails a code, opens the window with it, then reveals with a passkey", async () => {
    let open = false;
    invoke.mockImplementation(async (cmd: string, args: { code?: string }) => {
      switch (cmd) {
        case "vault_top_status":
          return status();
        case "vault_reveal_verify":
          if (args.code !== "123456") throw fail("E_REVEAL_CODE_INCORRECT");
          open = true;
          return { seconds: 177 };
        case "vault_entry_reveal_top":
          if (!open) throw fail("E_REVEAL_WINDOW_CLOSED");
          return null;
        default:
          return null;
      }
    });
    const w = mount(TopReveal, { props: { vault, item } });
    await flushPromises();
    await w.get("[data-test=top-send-code]").trigger("click");
    await flushPromises();
    expect(calls("vault_reveal_code")).toEqual([{ vault }]);

    await w.get("[data-test=top-code]").setValue("111111");
    await w.get("[data-test=top-code-form]").trigger("submit");
    await flushPromises();
    expect(w.get("[data-test=top-error]").text()).toBe("Incorrect code.");
    // The code field is cleared after each try.
    expect((w.get("[data-test=top-code]").element as HTMLInputElement).value).toBe("");

    await w.get("[data-test=top-code]").setValue("123456");
    await w.get("[data-test=top-code-form]").trigger("submit");
    await flushPromises();
    expect(w.get("[data-test=top-window]").text()).toBe("Reveal window open for 2:57.");

    await w.get("[data-test=top-reveal-passkey]").trigger("click");
    await flushPromises();
    expect(calls("vault_entry_reveal_top")).toEqual([{ vault, id: 9, revision: "r9" }]);
    expect(w.emitted("revealed")).toHaveLength(1);
  });

  it("starts over when the server closed the window, and says when PRF is missing", async () => {
    let answer = "E_REVEAL_WINDOW_CLOSED";
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_top_status") return status({ window: 60 });
      if (cmd === "vault_entry_reveal_top") throw fail(answer);
      return null;
    });
    const w = mount(TopReveal, { props: { vault, item } });
    await flushPromises();
    await w.get("[data-test=top-reveal-passkey]").trigger("click");
    await flushPromises();
    expect(w.get("[data-test=top-error]").text()).toBe("The reveal window has expired. Please verify again.");
    expect(w.find("[data-test=top-send-code]").exists()).toBe(true);

    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_top_status") return status({ window: 60 });
      if (cmd === "vault_entry_reveal_top") throw fail(answer);
      return null;
    });
    answer = "E_PRF_UNSUPPORTED";
    const again = mount(TopReveal, { props: { vault, item } });
    await flushPromises();
    await again.get("[data-test=top-reveal-passkey]").trigger("click");
    await flushPromises();
    expect(again.get("[data-test=top-error]").text()).toContain("top secrets can not be revealed or saved here");
  });

  it("says why nothing can be revealed", async () => {
    invoke.mockResolvedValue(status({ holders: false }));
    const own = mount(TopReveal, { props: { vault, item } });
    await flushPromises();
    expect(own.get("[data-test=top-no-holder]").text()).toBe("No linked passkey holds the top key.");
    expect(own.find("[data-test=top-send-code]").exists()).toBe(false);

    invoke.mockResolvedValue(status({ shared: false }));
    const team = mount(TopReveal, { props: { vault: { kind: "team", id: 4 }, item } });
    await flushPromises();
    expect(team.get("[data-test=top-not-shared]").text()).toBe("The owner has not given you top-secret access yet.");
  });
});

describe("EntryDetail of a top entry", () => {
  const revealed: Entry = {
    id: 9,
    tier: "top",
    type: "login",
    name: "Bank",
    revision: "r9",
    unlock: 3,
    revealedFor: 120,
    fields: [
      { key: "username", secret: false, empty: false, value: "ada" },
      { key: "password", secret: true, empty: false, value: null },
      { key: "url", secret: false, empty: true, value: null },
      { key: "notes", secret: false, empty: true, value: null },
    ],
  };
  const sealed: Entry = { ...revealed, unlock: null, revealedFor: null, fields: [] };

  it("shows revealed values until the window closes, then seals them again", async () => {
    vi.useFakeTimers();
    let shown: Entry = revealed;
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_entry") return shown;
      if (cmd === "vault_entry_reveal") return "pw";
      if (cmd === "vault_top_status") return status();
      return null;
    });
    const w = mount(EntryDetail, { props: { vault, item, vaultName: "Personal", updated: null } });
    await flushPromises();
    expect(w.get("[data-test=top-revealed]").text()).toContain("2:00");
    expect(w.get("[data-test=field-username]").text()).toContain("ada");
    await w.get("[data-test=reveal-password]").trigger("click");
    await flushPromises();
    expect(calls("vault_entry_reveal")).toEqual([{ vault, id: 9, revision: "r9", unlock: 3, field: "password" }]);
    expect(w.get("[data-test=field-password]").text()).toContain("pw");

    // Rust dropped them (auto-type typed it): the view reads again.
    shown = sealed;
    listeners.get("top-reveal-changed")?.({ payload: vault });
    await flushPromises();
    expect(w.find("[data-test=field-password]").exists()).toBe(false);
    expect(w.find("[data-test=top-reveal]").exists()).toBe(true);

    // Revealed again, then the countdown runs out.
    shown = { ...revealed, revealedFor: 2 };
    w.findComponent(TopReveal).vm.$emit("revealed");
    await flushPromises();
    expect(w.find("[data-test=top-revealed]").exists()).toBe(true);
    shown = sealed;
    await vi.advanceTimersByTimeAsync(3000);
    await flushPromises();
    expect(w.find("[data-test=top-revealed]").exists()).toBe(false);
  });

  it("hides on request", async () => {
    let shown: Entry = revealed;
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_entry") return shown;
      if (cmd === "vault_entry_hide_top") shown = sealed;
      if (cmd === "vault_top_status") return status();
      return null;
    });
    const w = mount(EntryDetail, { props: { vault, item, vaultName: "Personal", updated: null } });
    await flushPromises();
    await w.get("[data-test=top-hide]").trigger("click");
    await flushPromises();
    expect(calls("vault_entry_hide_top")).toEqual([{ vault, id: 9 }]);
    expect(w.find("[data-test=top-reveal]").exists()).toBe(true);
  });

  it("drops a secret still on its way when the entry seals", async () => {
    let shown: Entry = revealed;
    let answer: (v: string) => void = () => {};
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_entry") return shown;
      if (cmd === "vault_entry_reveal") return new Promise((resolve) => (answer = resolve));
      if (cmd === "vault_top_status") return status();
      return null;
    });
    const w = mount(EntryDetail, { props: { vault, item, vaultName: "Personal", updated: null } });
    await flushPromises();
    await w.get("[data-test=reveal-password]").trigger("click");
    await flushPromises();
    // The window ends while Show waits for Rust; its answer comes after.
    shown = sealed;
    listeners.get("top-reveal-changed")?.({ payload: vault });
    await flushPromises();
    answer("pw");
    await flushPromises();
    expect(w.find("[data-test=field-password]").exists()).toBe(false);
    // Not kept in the view's state either.
    expect((w.vm as unknown as { revealed: Record<string, string> }).revealed).toEqual({});
  });

  it("seals at once, not when the next read comes back", async () => {
    const pending: Array<(e: Entry) => void> = [];
    let stall = false;
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_entry") return stall ? new Promise<Entry>((resolve) => pending.push(resolve)) : revealed;
      if (cmd === "vault_top_status") return status();
      return null;
    });
    const w = mount(EntryDetail, { props: { vault, item, vaultName: "Personal", updated: null } });
    await flushPromises();
    expect(w.get("[data-test=field-username]").text()).toContain("ada");
    // Rust seals the entry; the read that follows stalls.
    stall = true;
    listeners.get("top-reveal-changed")?.({ payload: vault });
    await flushPromises();
    expect(pending).toHaveLength(1);
    expect(w.find("[data-test=field-username]").exists()).toBe(false);
    expect(w.find("[data-test=top-revealed]").exists()).toBe(false);
    expect(w.find("[data-test=top-reveal]").exists()).toBe(true);
  });

  it("hides at once, while Rust is still forgetting", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_entry") return revealed;
      if (cmd === "vault_entry_hide_top") return new Promise(() => {});
      if (cmd === "vault_top_status") return status();
      return null;
    });
    const w = mount(EntryDetail, { props: { vault, item, vaultName: "Personal", updated: null } });
    await flushPromises();
    await w.get("[data-test=top-hide]").trigger("click");
    await flushPromises();
    expect(w.find("[data-test=field-username]").exists()).toBe(false);
    expect(w.find("[data-test=top-revealed]").exists()).toBe(false);
  });

  it("stops showing revealed values when reading again fails", async () => {
    let read: () => Entry = () => revealed;
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_entry") return read();
      if (cmd === "vault_top_status") return status();
      return null;
    });
    const w = mount(EntryDetail, { props: { vault, item, vaultName: "Personal", updated: null } });
    await flushPromises();
    expect(w.get("[data-test=field-username]").text()).toContain("ada");
    read = () => {
      throw fail("E_NETWORK");
    };
    listeners.get("top-reveal-changed")?.({ payload: vault });
    await flushPromises();
    expect(w.find("[data-test=field-username]").exists()).toBe(false);
    expect(w.find("[data-test=top-revealed]").exists()).toBe(false);
    expect(w.find("[data-test=top-reveal]").exists()).toBe(true);
  });
});

describe("EntryEditor top create", () => {
  it("offers top protection only where the vault can take it, and asks for it", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_entry_new_uid") return "uid-2";
      if (cmd === "vault_top_status") return status({ canCreate: true });
      if (cmd === "vault_entry_create") return { id: 11, synced: true };
      return null;
    });
    const w = mount(EntryEditor, { props: { vault } });
    await flushPromises();
    expect(w.get("[data-test=protection-note]").text()).toBe("Opens with the vault.");
    await w.get("[data-test=protection-top]").trigger("click");
    expect(w.get("[data-test=protection-note]").text()).toContain("passkey tap");
    await w.get("[data-test=editor-name]").setValue("Bank");
    await w.get("[data-test=editor]").trigger("submit");
    await flushPromises();
    expect(calls("vault_entry_create")).toEqual([
      {
        vault,
        uid: "uid-2",
        kind: "login",
        top: true,
        draft: { name: "Bank", fields: { username: "", password: "", url: "", notes: "" } },
      },
    ]);

    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_entry_new_uid") return "uid-3";
      if (cmd === "vault_top_status") return status({ canCreate: false });
      return null;
    });
    const plain = mount(EntryEditor, { props: { vault } });
    await flushPromises();
    expect(plain.find("[data-test=protection-top]").exists()).toBe(false);
  });
});

describe("formatCountdown", () => {
  it("is m:ss", () => {
    expect(formatCountdown(177)).toBe("2:57");
    expect(formatCountdown(5)).toBe("0:05");
    expect(formatCountdown(-1)).toBe("0:00");
  });
});

describe("TopReveal code form", () => {
  it("stays for the vault across entries until the code is used or can't be", async () => {
    const team = { kind: "team" as const, id: 77 };
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_top_status") return status();
      if (cmd === "vault_reveal_verify") throw fail("E_REVEAL_CODE_EXPIRED");
      if (cmd === "vault_reveal_code") return null;
      return null;
    });
    const first = mount(TopReveal, { props: { vault: team, item } });
    await flushPromises();
    await first.get("[data-test=top-send-code]").trigger("click");
    await flushPromises();
    first.unmount();

    const other = mount(TopReveal, { props: { vault: team, item: { ...item, id: 10 } } });
    await flushPromises();
    expect(other.find("[data-test=top-code-form]").exists()).toBe(true);
    await other.get("[data-test=top-code]").setValue("123456");
    await other.get("[data-test=top-code-form]").trigger("submit");
    await flushPromises();
    expect(other.get("[data-test=top-error]").text()).toBe("The code has expired. Request a new one.");
    expect(other.find("[data-test=top-send-code]").exists()).toBe(true);
    expect(calls("vault_reveal_code")).toHaveLength(1);
  });

  it("is forgotten when it can't be used, even after leaving the entry", async () => {
    const team = { kind: "team" as const, id: 78 };
    let verified: (e: unknown) => void = () => {};
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_top_status") return status();
      if (cmd === "vault_reveal_verify") return new Promise((_, reject) => (verified = reject));
      return null;
    });
    const first = mount(TopReveal, { props: { vault: team, item } });
    await flushPromises();
    await first.get("[data-test=top-send-code]").trigger("click");
    await flushPromises();
    await first.get("[data-test=top-code]").setValue("123456");
    await first.get("[data-test=top-code-form]").trigger("submit");
    await flushPromises();
    first.unmount();
    verified(fail("E_REVEAL_CODE_ATTEMPTS"));
    await flushPromises();

    const other = mount(TopReveal, { props: { vault: team, item: { ...item, id: 10 } } });
    await flushPromises();
    expect(other.find("[data-test=top-send-code]").exists()).toBe(true);
  });

  it("says too many codes only when asking for one", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_top_status") return status();
      if (cmd === "vault_reveal_code") throw fail("E_RATE_LIMITED");
      return null;
    });
    const w = mount(TopReveal, { props: { vault: { kind: "team" as const, id: 79 }, item } });
    await flushPromises();
    await w.get("[data-test=top-send-code]").trigger("click");
    await flushPromises();
    expect(w.get("[data-test=top-error]").text()).toBe("Too many codes were asked for. Wait a few minutes and try again.");

    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "vault_top_status") return status({ window: 60 });
      if (cmd === "vault_entry_reveal_top") throw fail("E_RATE_LIMITED");
      return null;
    });
    const open = mount(TopReveal, { props: { vault: { kind: "team" as const, id: 80 }, item } });
    await flushPromises();
    await open.get("[data-test=top-reveal-passkey]").trigger("click");
    await flushPromises();
    expect(open.get("[data-test=top-error]").text()).toBe("Too many attempts. Wait a minute and try again.");
  });
});
