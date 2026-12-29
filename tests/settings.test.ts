import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ref } from "vue";

const invoke = vi.fn();
const listeners = new Map<string, (e: { payload: unknown }) => void>();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...args: unknown[]) => invoke(...args) }));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (name: string, cb: (e: { payload: unknown }) => void) => {
    listeners.set(name, cb);
    return () => listeners.delete(name);
  }),
}));

import SecurityActivity from "../src/components/SecurityActivity.vue";
import SettingsView from "../src/components/SettingsView.vue";
import { type SecurityEvent, eventDetail, eventLabel } from "../src/lib/activity";
import { locale, setLocale } from "../src/lib/i18n";
import { pickedLocale } from "../src/lib/settings";
import { type UpdateStatus, updates } from "../src/lib/updates";
import type { useVaultShell } from "../src/lib/vaultShell";
import type { VaultRef, VaultSummary } from "../src/lib/vaults";

const fail = (code: string) => ({ code, status: 0, message: null });
const calls = (cmd: string) => invoke.mock.calls.filter(([c]) => c === cmd).map(([, a]) => a);
const deferred = <T>() => {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((r) => (resolve = r));
  return { promise, resolve };
};

const vault = (id: number, name: string): VaultSummary => ({
  kind: "private",
  id,
  name,
  position: id,
  secretsTotal: 0,
  topEnabled: false,
  autoLockMinutes: 15,
  passkeys: 0,
  syncedAt: null,
  team: null,
});
const event = (id: number, name: string, over: Partial<SecurityEvent> = {}): SecurityEvent => ({
  id,
  event: name,
  ip: null,
  userAgent: null,
  meta: null,
  createdAt: null,
  ...over,
});

beforeEach(() => {
  invoke.mockReset();
  listeners.clear();
  setLocale("en");
  pickedLocale.value = null;
});

describe("security activity", () => {
  it("shows nothing until a vault passphrase confirms, then pages without repeats", async () => {
    invoke.mockImplementation(async (cmd: string, args: { page?: number }) => {
      if (cmd === "security_activity") {
        return args.page === 1
          ? { events: [event(3, "login.succeeded"), event(2, "token.issued")], nextPage: 2 }
          : { events: [event(2, "token.issued"), event(1, "vault.created")], nextPage: null };
      }
    });
    const w = mount(SecurityActivity, { props: { vaults: [vault(1, "Private")], quick: null } });
    await flushPromises();
    expect(w.find('[data-test="activity-locked"]').exists()).toBe(true);
    expect(calls("security_activity")).toEqual([]);

    await w.find('[data-test="activity-passphrase"]').setValue("hunter2");
    await w.find('[data-test="activity-passphrase-form"]').trigger("submit");
    await flushPromises();
    expect(calls("security_activity_confirm")).toEqual([
      { confirm: { method: "passphrase", vault: { kind: "private", id: 1 }, passphrase: "hunter2" } },
    ]);
    expect(w.text()).toContain("Signed in");
    expect(w.text()).toContain("App signed in on a device");

    await w.find('[data-test="activity-more"]').trigger("click");
    await flushPromises();
    expect(w.findAll('[data-test="activity-token.issued"]')).toHaveLength(1);
    expect(w.text()).toContain("Vault created");
    expect(w.find('[data-test="activity-more"]').exists()).toBe(false);

    // Leaving closes the gate in Rust.
    w.unmount();
    expect(calls("security_activity_close")).toHaveLength(1);
  });

  it("confirms with quick unlock, and says why when it can't", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "security_activity_confirm") throw fail("E_QUICK_CANCELLED");
      if (cmd === "security_activity") return { events: [], nextPage: null };
    });
    const v: VaultRef = { kind: "private", id: 1 };
    const w = mount(SecurityActivity, {
      props: { vaults: [vault(1, "Private")], quick: { vault: v, method: "Touch ID" } },
    });
    await w.find('[data-test="activity-quick"]').trigger("click");
    await flushPromises();
    expect(calls("security_activity_confirm")).toEqual([
      { confirm: { method: "quick", vault: v, prompt: "view the account’s security activity" } },
    ]);
    expect(w.find('[data-test="activity-gate-error"]').exists()).toBe(true);
    expect(w.find('[data-test="activity-locked"]').exists()).toBe(true);

    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "security_activity") return { events: [], nextPage: null };
    });
    await w.find('[data-test="activity-quick"]').trigger("click");
    await flushPromises();
    expect(w.find('[data-test="activity-empty"]').exists()).toBe(true);
  });

  it("locks again when Rust closes it, dropping a page still on its way", async () => {
    const late = deferred<unknown>();
    let first = true;
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd !== "security_activity") return;
      if (first) {
        first = false;
        return { events: [event(1, "login.failed")], nextPage: 2 };
      }
      return late.promise;
    });
    const w = mount(SecurityActivity, { props: { vaults: [vault(1, "Private")], quick: null } });
    await flushPromises();
    await w.find('[data-test="activity-passphrase"]').setValue("pw");
    await w.find('[data-test="activity-passphrase-form"]').trigger("submit");
    await flushPromises();
    expect(w.find('[data-test="activity-login.failed"]').exists()).toBe(true);

    await w.find('[data-test="activity-more"]').trigger("click");
    listeners.get("security-activity-closed")!({ payload: null });
    await flushPromises();
    expect(w.find('[data-test="activity-locked"]').exists()).toBe(true);
    late.resolve({ events: [event(5, "password.changed")], nextPage: null });
    await flushPromises();
    expect(w.find('[data-test="activity-locked"]').exists()).toBe(true);
    expect(w.text()).not.toContain("Account password changed");

    // Confirmed again: the list loads (the dropped page left nothing stuck).
    await w.find('[data-test="activity-passphrase"]').setValue("pw");
    await w.find('[data-test="activity-passphrase-form"]').trigger("submit");
    await flushPromises();
    expect(w.text()).toContain("Account password changed");
  });

  it("stays locked when Rust closes it while the person confirms", async () => {
    const confirming = deferred<void>();
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "security_activity_confirm") return confirming.promise;
      if (cmd === "security_activity") return { events: [event(1, "login.failed")], nextPage: null };
    });
    const w = mount(SecurityActivity, { props: { vaults: [vault(1, "Private")], quick: null } });
    await flushPromises();
    await w.find('[data-test="activity-passphrase"]').setValue("pw");
    await w.find('[data-test="activity-passphrase-form"]').trigger("submit");
    listeners.get("security-activity-closed")!({ payload: null });
    confirming.resolve();
    await flushPromises();
    expect(w.find('[data-test="activity-locked"]').exists()).toBe(true);
    expect(calls("security_activity")).toEqual([]);
    // Rust may have opened it after the close reached it: closed again.
    expect(calls("security_activity_close")).toHaveLength(1);
  });

  it("locks again when a page is refused for want of the gate", async () => {
    let first = true;
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd !== "security_activity") return;
      if (first) {
        first = false;
        return { events: [event(1, "login.failed")], nextPage: 2 };
      }
      throw fail("E_ACTIVITY_LOCKED");
    });
    const w = mount(SecurityActivity, { props: { vaults: [vault(1, "Private")], quick: null } });
    await w.find('[data-test="activity-passphrase"]').setValue("pw");
    await w.find('[data-test="activity-passphrase-form"]').trigger("submit");
    await flushPromises();
    await w.find('[data-test="activity-more"]').trigger("click");
    await flushPromises();
    expect(w.find('[data-test="activity-locked"]').exists()).toBe(true);
    expect(w.find('[data-test="activity-error"]').exists()).toBe(false);
  });

  it("labels events like the web, and never from Object.prototype", () => {
    expect(eventLabel("two_factor.disabled")).toBe("Two-factor authentication disabled");
    expect(eventLabel("something.new")).toBe("something.new");
    expect(eventLabel("constructor")).toBe("constructor");
    const detail = eventDetail(
      event(1, "vault.passkey_linked", {
        ip: "203.0.113.4",
        createdAt: "2026-12-08T10:00:00Z",
        meta: { vault: "Private", passkey: "YubiKey", from: "a", to: 3 },
      }),
      () => "8 Dec",
    );
    expect(detail).toBe('Private · passkey "YubiKey" · 203.0.113.4 · 8 Dec');
  });
});

const shell = (unlocked: VaultRef[] = [], quickOn: VaultRef[] = []) => {
  const all = [vault(1, "Private"), { ...vault(2, "Team"), kind: "team" as const }];
  const same = (a: VaultRef, b: VaultRef) => a.kind === b.kind && a.id === b.id;
  return {
    allVaults: ref(all),
    quick: ref({ method: "touchId" }),
    quickAvailable: ref(true),
    quickBusy: ref(false),
    error: ref<string | null>(null),
    quickOn: (v: VaultRef) => quickOn.some((x) => same(x, v)),
    isUnlocked: (v: VaultRef) => unlocked.some((x) => same(x, v)),
    enableQuickFor: vi.fn(),
    disableQuickFor: vi.fn(),
  } as unknown as ReturnType<typeof useVaultShell>;
};
const me = { id: 1, name: "Ada", email: "ada@example.com", locale: "en", has_passkeys: true, features: [] };
const settings = (over: Record<string, unknown> = {}) => ({
  clipboardClearSecs: 30,
  clipboardChoices: [0, 10, 30, 60, 120],
  locale: null,
  localeUnsynced: false,
  launchAtLogin: "off",
  captureExclusion: true,
  captureExclusionFailed: false,
  crashReports: false,
  crashReportsUnsaved: false,
  ...over,
});

describe("settings", () => {
  it("keeps the clipboard timer, and puts it back when it can't be saved", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "settings_get") return settings();
      if (cmd === "settings_set_clipboard") throw fail("E_IO");
    });
    const w = mount(SettingsView, { props: { me, shell: shell() } });
    await flushPromises();
    const select = w.find<HTMLSelectElement>('[data-test="clipboard-secs"]');
    expect(select.element.value).toBe("30");
    await select.setValue("60");
    await flushPromises();
    expect(calls("settings_set_clipboard")).toEqual([{ secs: 60 }]);
    expect(select.element.value).toBe("30");
    expect(w.find('[data-test="settings-error"]').exists()).toBe(true);
  });

  it("switches the language at once, and says when the account didn't get it", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "settings_get") return settings();
      if (cmd === "account_set_locale") return { synced: false };
    });
    const w = mount(SettingsView, { props: { me, shell: shell() } });
    await flushPromises();
    await w.find('[data-test="locale-pl"]').trigger("click");
    expect(locale.value).toBe("pl");
    expect(pickedLocale.value).toBe("pl");
    await flushPromises();
    expect(calls("account_set_locale")).toEqual([{ locale: "pl" }]);
    expect(w.find('[data-test="locale-not-synced"]').exists()).toBe(true);

    // Still not sent when Settings opens again: still said.
    invoke.mockImplementation(async (cmd: string) =>
      cmd === "settings_get" ? settings({ locale: "pl", localeUnsynced: true }) : undefined,
    );
    const again = mount(SettingsView, { props: { me, shell: shell() } });
    await flushPromises();
    expect(again.find('[data-test="locale-not-synced"]').exists()).toBe(true);
  });

  it("turns launch at login on, and hides it where it can't work", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "settings_get") return settings();
      if (cmd === "settings_set_launch_at_login") return "needsApproval";
    });
    const w = mount(SettingsView, { props: { me, shell: shell() } });
    await flushPromises();
    const box = w.find<HTMLInputElement>('[data-test="launch-at-login"]');
    expect(box.element.checked).toBe(false);
    await box.trigger("change");
    await flushPromises();
    expect(calls("settings_set_launch_at_login")).toEqual([{ on: true }]);
    expect(w.find('[data-test="settings-launch"]').text()).toContain("Login Items");

    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "settings_get") return settings({ launchAtLogin: "unsupported" });
    });
    const other = mount(SettingsView, { props: { me, shell: shell() } });
    await flushPromises();
    expect(other.find('[data-test="settings-launch"]').exists()).toBe(false);
  });

  it("mentions macOS screen recorders on macOS only", async () => {
    invoke.mockImplementation(async (cmd: string) => (cmd === "settings_get" ? settings() : undefined));
    const agent = vi.spyOn(navigator, "userAgent", "get");
    for (const [ua, shown] of [
      ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)", true],
      ["Mozilla/5.0 (Windows NT 10.0; Win64; x64)", false],
    ] as const) {
      agent.mockReturnValue(ua);
      const w = mount(SettingsView, { props: { me, shell: shell() } });
      await flushPromises();
      expect(w.find("[data-test=capture-mac-note]").exists()).toBe(shown);
      w.unmount();
    }
    agent.mockRestore();
  });

  it("hides the windows from capture by default and sends crash reports only when asked", async () => {
    let failCrash = false;
    let stored = true;
    let crashOn = false;
    invoke.mockImplementation(async (cmd: string, args?: { on: boolean }) => {
      if (cmd === "settings_get") return settings({ crashReports: crashOn, crashReportsUnsaved: !stored });
      if (cmd === "settings_set_crash_reports") {
        if (failCrash) throw fail("E_CRASH_REPORTS");
        crashOn = args!.on;
        return stored;
      }
    });
    const w = mount(SettingsView, { props: { me, shell: shell() } });
    await flushPromises();
    const capture = w.find<HTMLInputElement>('[data-test="capture-exclusion"]');
    const crash = w.find<HTMLInputElement>('[data-test="crash-reports"]');
    expect(capture.element.checked).toBe(true);
    expect(crash.element.checked).toBe(false);
    await capture.trigger("change");
    await crash.trigger("change");
    await flushPromises();
    expect(calls("settings_set_capture_exclusion")).toEqual([{ on: false }]);
    expect(calls("settings_set_crash_reports")).toEqual([{ on: true }]);
    expect(crash.element.checked).toBe(true);
    // Failed (Rust changed nothing): shown as it is, on, so the opt-out can be tried again.
    failCrash = true;
    await crash.trigger("change");
    await flushPromises();
    expect(crash.element.checked).toBe(true);
    expect(w.find('[data-test="settings-error"]').exists()).toBe(true);
    expect(w.find('[data-test="crash-reports-unsaved"]').exists()).toBe(false);
    // Off for this run but not saved (Rust says so): shown off, and said.
    failCrash = false;
    stored = false;
    await crash.trigger("change");
    await flushPromises();
    expect(calls("settings_set_crash_reports").at(-1)).toEqual({ on: false });
    expect(crash.element.checked).toBe(false);
    expect(w.find('[data-test="crash-reports-unsaved"]').exists()).toBe(true);
  });

  it("says when going back after a failed capture change didn't take either", async () => {
    let failed = false;
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "settings_get") return settings({ captureExclusionFailed: failed });
      if (cmd === "settings_set_capture_exclusion") {
        failed = true;
        throw fail("E_CAPTURE_EXCLUSION");
      }
    });
    const w = mount(SettingsView, { props: { me, shell: shell() } });
    await flushPromises();
    expect(w.find('[data-test="capture-exclusion-failed"]').exists()).toBe(false);
    await w.find('[data-test="capture-exclusion"]').trigger("change");
    await flushPromises();
    expect(w.find<HTMLInputElement>('[data-test="capture-exclusion"]').element.checked).toBe(true);
    expect(w.find('[data-test="capture-exclusion-failed"]').exists()).toBe(true);
  });

  it("warns when what holds after a failed privacy change can't be read back", async () => {
    let loaded = false;
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "settings_get") {
        if (loaded) throw fail("E_IO");
        loaded = true;
        return settings({ crashReports: true });
      }
      if (cmd.startsWith("settings_set_")) throw fail("E_SETTINGS_SAVE");
    });
    const w = mount(SettingsView, { props: { me, shell: shell() } });
    await flushPromises();
    await w.find('[data-test="capture-exclusion"]').trigger("change");
    await flushPromises();
    expect(w.find('[data-test="capture-exclusion-failed"]').exists()).toBe(true);
    // An opt-out that failed before Rust could confirm it: not shown as off.
    await w.find('[data-test="crash-reports"]').trigger("change");
    await flushPromises();
    expect(w.find<HTMLInputElement>('[data-test="crash-reports"]').element.checked).toBe(true);
    expect(w.find('[data-test="crash-reports-unsaved"]').exists()).toBe(false);
    expect(w.find('[data-test="settings-error"]').exists()).toBe(true);
  });

  it("shows a privacy change only once Rust confirms it", async () => {
    let answer: (saved: boolean) => void = () => {};
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "settings_get") return settings({ crashReports: true });
      if (cmd === "settings_set_crash_reports") return new Promise<boolean>((resolve) => (answer = resolve));
    });
    const w = mount(SettingsView, { props: { me, shell: shell() } });
    await flushPromises();
    const crash = w.find<HTMLInputElement>('[data-test="crash-reports"]');
    await crash.setValue(false);
    await flushPromises();
    expect(calls("settings_set_crash_reports")).toEqual([{ on: false }]);
    // Pending: neither on nor off.
    expect(crash.element.indeterminate).toBe(true);
    expect(crash.element.checked).toBe(true);
    answer(true);
    await flushPromises();
    expect(crash.element.indeterminate).toBe(false);
    expect(crash.element.checked).toBe(false);
  });

  it("keeps keyboard focus on a privacy box while a change is applied, and ignores it meanwhile", async () => {
    let answer: () => void = () => {};
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "settings_get") return settings();
      if (cmd === "settings_set_capture_exclusion") return new Promise<void>((resolve) => (answer = resolve));
    });
    const w = mount(SettingsView, { props: { me, shell: shell() }, attachTo: document.body });
    await flushPromises();
    const capture = w.find<HTMLInputElement>('[data-test="capture-exclusion"]');
    const crash = w.find<HTMLInputElement>('[data-test="crash-reports"]');
    capture.element.focus();
    await capture.setValue(false);
    await flushPromises();
    // Not disabled (that would drop focus), only marked so.
    expect(capture.element.disabled).toBe(false);
    expect(capture.attributes("aria-disabled")).toBe("true");
    expect(crash.attributes("aria-disabled")).toBe("true");
    expect(document.activeElement).toBe(capture.element);
    // A press on either box meanwhile changes nothing.
    await crash.setValue(true);
    await flushPromises();
    expect(calls("settings_set_crash_reports")).toEqual([]);
    expect(crash.element.checked).toBe(false);
    expect(crash.element.indeterminate).toBe(false);
    // A real click on the pending box clears `indeterminate` in the browser; it stays pending.
    capture.element.click();
    await flushPromises();
    expect(calls("settings_set_capture_exclusion")).toHaveLength(1);
    expect(capture.element.checked).toBe(true);
    expect(capture.element.indeterminate).toBe(true);
    answer();
    await flushPromises();
    expect(capture.attributes("aria-disabled")).toBe("false");
    expect(document.activeElement).toBe(capture.element);
    w.unmount();
  });

  it("explains a failed privacy change", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "settings_get") return settings();
      if (cmd === "settings_set_capture_exclusion") throw fail("E_CAPTURE_EXCLUSION");
      if (cmd === "settings_set_crash_reports") throw fail("E_CRASH_REPORTS");
    });
    const w = mount(SettingsView, { props: { me, shell: shell() } });
    await flushPromises();
    await w.find('[data-test="capture-exclusion"]').trigger("change");
    await flushPromises();
    expect(w.get('[data-test="settings-error"]').text()).toBe(
      "Could not change the screen capture setting on every window. Nothing was changed.",
    );
    await w.find('[data-test="crash-reports"]').trigger("change");
    await flushPromises();
    expect(w.get('[data-test="settings-error"]').text()).toBe(
      "Could not change the crash report setting. Nothing was changed. Try again.",
    );
  });

  it("shows protection from capture as neither on nor off while it changes", async () => {
    let answer: () => void = () => {};
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "settings_get") return settings();
      if (cmd === "settings_set_capture_exclusion") return new Promise<void>((resolve) => (answer = resolve));
    });
    const w = mount(SettingsView, { props: { me, shell: shell() } });
    await flushPromises();
    const capture = w.find<HTMLInputElement>('[data-test="capture-exclusion"]');
    await capture.setValue(false);
    await flushPromises();
    expect(capture.element.indeterminate).toBe(true);
    expect(capture.attributes("aria-busy")).toBe("true");
    answer();
    await flushPromises();
    expect(capture.element.indeterminate).toBe(false);
    expect(capture.element.checked).toBe(false);
  });

  it("shows crash reports off for this run when the opt-out couldn't be saved, on a later visit too", async () => {
    invoke.mockImplementation(async (cmd: string) =>
      cmd === "settings_get" ? settings({ crashReports: false, crashReportsUnsaved: true }) : undefined,
    );
    const w = mount(SettingsView, { props: { me, shell: shell() } });
    await flushPromises();
    expect(w.find<HTMLInputElement>('[data-test="crash-reports"]').element.checked).toBe(false);
    expect(w.find('[data-test="crash-reports-unsaved"]').exists()).toBe(true);
  });

  it("says when hiding from capture didn't take, and goes back on a failed change", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "settings_get") return settings({ captureExclusionFailed: true });
      if (cmd === "settings_set_capture_exclusion") throw fail("E_CAPTURE_EXCLUSION");
    });
    const w = mount(SettingsView, { props: { me, shell: shell() } });
    await flushPromises();
    expect(w.find('[data-test="capture-exclusion-failed"]').exists()).toBe(true);
    const capture = w.find<HTMLInputElement>('[data-test="capture-exclusion"]');
    await capture.trigger("change");
    await flushPromises();
    expect(capture.element.checked).toBe(true);
    expect(w.find('[data-test="capture-exclusion-failed"]').exists()).toBe(true);
  });

  it("turns quick unlock on only from an unlocked vault, and off from any", async () => {
    invoke.mockImplementation(async (cmd: string) => (cmd === "settings_get" ? settings() : undefined));
    const s = shell([{ kind: "private", id: 1 }], [{ kind: "team", id: 2 }]);
    const w = mount(SettingsView, { props: { me, shell: s } });
    await flushPromises();
    const privateRow = w.find('[data-test="quick-private:1"]');
    await privateRow.find("button").trigger("click");
    expect(s.enableQuickFor).toHaveBeenCalledWith({ kind: "private", id: 1 }, expect.stringContaining("Private"));
    const teamRow = w.find('[data-test="quick-team:2"]');
    expect(teamRow.text()).toContain("On");
    await teamRow.find("button").trigger("click");
    expect(s.disableQuickFor).toHaveBeenCalledWith({ kind: "team", id: 2 });
  });

  it("offers quick unlock to confirm security activity when a vault has it", async () => {
    invoke.mockImplementation(async (cmd: string) => (cmd === "settings_get" ? settings() : undefined));
    const w = mount(SettingsView, { props: { me, shell: shell([], [{ kind: "team", id: 2 }]) } });
    await flushPromises();
    await w.find('[data-test="open-activity"]').trigger("click");
    const quick = w.find('[data-test="activity-quick"]');
    expect(quick.exists()).toBe(true);
    expect(quick.text()).toContain("Touch ID");
    expect(quick.text()).toContain("Team");
  });
});

describe("settings → updates", () => {
  const update = (over: Partial<UpdateStatus> = {}): UpdateStatus => ({
    revision: 1,
    channel: "github",
    current: "1.0.0",
    available: null,
    checking: false,
    installing: false,
    ...over,
  });
  const open = async (s: UpdateStatus) => {
    updates.value = s;
    invoke.mockImplementation(async (cmd: string) => (cmd === "settings_get" ? settings() : undefined));
    const w = mount(SettingsView, { props: { me, shell: shell() } });
    await flushPromises();
    return w.get('[data-test="settings-updates"]');
  };

  it("shows the version and offers a newer one on macOS", async () => {
    const section = await open(update({ available: "1.1.0" }));
    expect(section.text()).toContain("Version 1.0.0");
    expect(section.get('[data-test="settings-update-available"]').text()).toBe("MurmurVault 1.1.0 is available.");
    expect(section.find('[data-test="update-install"]').exists()).toBe(true);
  });

  it("points to the Store on Windows, and says when a build doesn't update", async () => {
    const store = await open(update({ channel: "store" }));
    expect(store.text()).toContain("MurmurVault updates through the Microsoft Store.");
    expect(store.find('[data-test="update-store"]').exists()).toBe(true);
    const none = await open(update({ channel: "none" }));
    expect(none.get('[data-test="settings-update-none"]').text()).toBe("This build doesn't update itself.");
    expect(none.find('[data-test="update-actions"]').exists()).toBe(false);
  });
});
