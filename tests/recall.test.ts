import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ref } from "vue";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...args: unknown[]) => invoke(...args) }));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

import RecallNudge from "../src/components/RecallNudge.vue";
import SettingsView from "../src/components/SettingsView.vue";
import type { useVaultShell } from "../src/lib/vaultShell";
import type { VaultRef, VaultSummary } from "../src/lib/vaults";

const vault: VaultRef = { kind: "private", id: 1 };
const calls = (cmd: string) => invoke.mock.calls.filter(([c]) => c === cmd).map(([, a]) => a);
const fail = (code: string) => ({ code, status: 0, message: null });

/** `answers` is what each check gives: an error code, or null when the passphrase is right. */
const backend = (due: boolean, answers: (string | null)[] = []) =>
  invoke.mockImplementation(async (cmd: string) => {
    if (cmd === "vault_recall_status") return { enabled: true, due };
    if (cmd === "vault_recall_check") {
      const code = answers.shift();
      if (code) throw fail(code);
    }
    return null;
  });

const nudge = async () => {
  const w = mount(RecallNudge, { props: { vault } });
  await flushPromises();
  return w;
};

beforeEach(() => {
  vi.useRealTimers();
  invoke.mockReset();
});

describe("passphrase check", () => {
  it("stays away until it is due", async () => {
    backend(false);
    const w = await nudge();
    expect(calls("vault_recall_status")).toEqual([{ vault }]);
    expect(w.find("[data-test=recall-nudge]").exists()).toBe(false);
  });

  it("says when the passphrase is wrong, clears the field, and confirms the right one", async () => {
    backend(true, ["E_PASSPHRASE_INCORRECT", null]);
    const w = await nudge();
    await w.get("[data-test=recall-start]").trigger("click");
    const input = () => w.get<HTMLInputElement>("[data-test=recall-input]");
    await input().setValue("wrong");
    await w.get("[data-test=recall-form]").trigger("submit");
    expect(input().element.value).toBe("");
    await flushPromises();
    expect(w.get("[data-test=recall-error]").text()).toContain("That is not this vault’s passphrase.");

    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    await input().setValue("right");
    await w.get("[data-test=recall-form]").trigger("submit");
    await vi.advanceTimersByTimeAsync(0);
    expect(calls("vault_recall_check")).toEqual([
      { vault, passphrase: "wrong" },
      { vault, passphrase: "right" },
    ]);
    expect(w.find("[data-test=recall-nudge]").exists()).toBe(false);
    expect(w.get("[data-test=recall-ok]").text()).toContain("30 days");
    await vi.advanceTimersByTimeAsync(8_000);
    expect(w.find("[data-test=recall-ok]").exists()).toBe(false);
  });

  it("“Not now” puts it off", async () => {
    backend(true);
    const w = await nudge();
    await w.get("[data-test=recall-not-now]").trigger("click");
    expect(calls("vault_recall_snooze")).toEqual([{ vault }]);
    expect(w.find("[data-test=recall-nudge]").exists()).toBe(false);
  });
});

describe("Settings", () => {
  const summary: VaultSummary = {
    kind: "private",
    id: 1,
    name: "Personal",
    position: 0,
    secretsTotal: 0,
    topEnabled: false,
    autoLockMinutes: 15,
    passkeys: 0,
    syncedAt: null,
    team: null,
  };
  const shell = {
    allVaults: ref([summary]),
    quick: ref(null),
    quickAvailable: ref(false),
    quickOn: () => false,
    quickBusy: ref(false),
    isUnlocked: () => false,
    error: ref(null),
  } as unknown as ReturnType<typeof useVaultShell>;

  const settings = async (saves: boolean) => {
    let enabled = true;
    invoke.mockImplementation(async (cmd: string, args: { enabled: boolean }) => {
      if (cmd === "settings_get") return { clipboardChoices: [] };
      if (cmd === "vault_recall_status") return { enabled, due: false };
      if (cmd === "vault_recall_set_enabled") {
        if (!saves) throw fail("E_CACHE");
        enabled = args.enabled;
      }
      return null;
    });
    const w = mount(SettingsView, { props: { me: null, shell } });
    await flushPromises();
    const box = w.get<HTMLInputElement>('[data-test="recall-private:1"]');
    expect(box.element.checked).toBe(true);
    await box.setValue(false);
    await flushPromises();
    expect(calls("vault_recall_set_enabled")).toEqual([{ vault, enabled: false }]);
    return { w, box };
  };

  it("turns the check off per vault", async () => {
    const { box } = await settings(true);
    expect(box.element.checked).toBe(false);
  });

  it("shows it still on when that couldn't be saved", async () => {
    const { w, box } = await settings(false);
    expect(box.element.checked).toBe(true);
    expect(w.find("[data-test=settings-error]").exists()).toBe(true);
  });
});
