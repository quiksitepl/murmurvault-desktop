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

import App from "../src/App.vue";
import SignInView from "../src/components/SignInView.vue";
import { locale, setLocale as setUiLocale } from "../src/lib/i18n";
import { isCommandError, openWeb, setLocale, signIn, type SessionStatus } from "../src/lib/session";
import { pickedLocale } from "../src/lib/settings";

const signedOut: SessionStatus = {
  revision: 1,
  state: "signedOut",
  me: null,
  frozenUntil: null,
  upgradeRequired: false,
  signedOutReason: null,
  server: "staging.murmurvault.com",
  signingIn: false,
  wipePending: false,
};

const signedIn: SessionStatus = {
  ...signedOut,
  revision: 2,
  state: "signedIn",
  me: { id: 1, name: "Ada", email: "ada@example.com", locale: "pl", has_passkeys: true, features: [] },
};

// A mounted App's locale watcher would answer the next test's locale reset.
enableAutoUnmount(afterEach);

beforeEach(() => {
  invoke.mockReset();
  listeners.clear();
  setUiLocale("en");
  pickedLocale.value = null;
});

/** A backend that answers the shell's startup reads. */
const backend = (status: SessionStatus, extra: Record<string, (args: Record<string, unknown>) => unknown> = {}) =>
  invoke.mockImplementation(async (cmd: string, args: Record<string, unknown> = {}) => {
    if (extra[cmd]) return extra[cmd](args);
    switch (cmd) {
      case "session_status":
        return status;
      case "probe_status":
        return { probe_build: false };
      case "vaults_list":
        return { vaults: [], teamVaults: [], teamAvailable: false };
      case "vaults_unlocked":
        return [];
      default:
        return null;
    }
  });

describe("session wrappers", () => {
  it("send the argument names the commands expect", async () => {
    invoke.mockResolvedValue(undefined);
    await signIn();
    expect(invoke).toHaveBeenCalledWith("sign_in", { pages: null });
    await setLocale("de");
    expect(invoke).toHaveBeenCalledWith("set_locale", { locale: "de" });
    await openWeb({ page: "vault", id: 3 });
    expect(invoke).toHaveBeenCalledWith("open_web", { page: { page: "vault", id: 3 } });
  });

  it("recognises command errors", () => {
    expect(isCommandError({ code: "E_AUTH_DENIED", status: 0, message: null })).toBe(true);
    expect(isCommandError("boom")).toBe(false);
  });
});

describe("SignInView", () => {
  it("signs in with localized browser pages and shows errors by meaning", async () => {
    setUiLocale("pl");
    invoke.mockResolvedValueOnce(signedIn);
    const w = mount(SignInView, { props: { status: signedOut, probe: false } });
    await w.get("[data-test=sign-in]").trigger("click");
    await flushPromises();
    const [cmd, args] = invoke.mock.calls[0]!;
    expect(cmd).toBe("sign_in");
    expect((args as { pages: { lang: string; successTitle: string } }).pages).toMatchObject({
      lang: "pl",
      successTitle: "Wróć do MurmurVault",
    });
    expect(w.emitted("status")?.[0]).toEqual([signedIn]);

    invoke.mockRejectedValueOnce({ code: "E_AUTH_DENIED", status: 0, message: null });
    await w.get("[data-test=sign-in]").trigger("click");
    await flushPromises();
    expect(w.get("[data-test=sign-in-error]").text()).toBe("Logowanie zostało anulowane w przeglądarce.");

    // Cancelling the attempt is not an error.
    invoke.mockRejectedValueOnce({ code: "E_AUTH_CANCELLED", status: 0, message: null });
    await w.get("[data-test=sign-in]").trigger("click");
    await flushPromises();
    expect(w.find("[data-test=sign-in-error]").exists()).toBe(false);
  });

  it("explains why the last session ended", async () => {
    const w = mount(SignInView, {
      props: { status: { ...signedOut, signedOutReason: "remoteRevokeFailed", wipePending: true }, probe: false },
    });
    expect(w.get("[data-test=reason]").text()).toContain("Settings → Authentication");
    expect(w.find("[data-test=wipe-pending]").exists()).toBe(true);
  });

  it("offers cancel while waiting for the browser", async () => {
    invoke.mockResolvedValue(null);
    const w = mount(SignInView, { props: { status: { ...signedOut, signingIn: true }, probe: false } });
    expect(w.find("[data-test=sign-in]").exists()).toBe(false);
    await w.get("[data-test=waiting] button").trigger("click");
    expect(invoke).toHaveBeenCalledWith("sign_in_cancel");
  });
});

describe("App", () => {
  it("shows sign-in, then the vaults once signed in, and back on sign-out", async () => {
    backend(signedOut);
    const w = mount(App);
    await flushPromises();
    expect(w.find("[data-test=sign-in]").exists()).toBe(true);

    listeners.get("session-changed")?.({ payload: signedIn });
    await flushPromises();
    expect(w.find("[data-test=sign-in]").exists()).toBe(false);
    expect(w.find("[data-test=sign-out]").exists()).toBe(true);

    // An older status arriving late changes nothing.
    listeners.get("session-changed")?.({ payload: signedOut });
    await flushPromises();
    expect(w.find("[data-test=sign-out]").exists()).toBe(true);

    listeners.get("session-changed")?.({ payload: { ...signedOut, revision: 3 } });
    await flushPromises();
    expect(w.find("[data-test=sign-in]").exists()).toBe(true);
  });

  it("follows the account's language, tells Rust and relabels the tray", async () => {
    backend(signedIn);
    mount(App);
    await flushPromises();
    expect(locale.value).toBe("pl");
    expect(document.documentElement.lang).toBe("pl");
    expect(invoke).toHaveBeenCalledWith("set_locale", { locale: "pl" });
    expect(invoke).toHaveBeenCalledWith("tray_labels", {
      labels: { open: "Otwórz MurmurVault", lockAll: "Zablokuj wszystkie sejfy", quit: "Zakończ MurmurVault" },
    });
  });

  it("gives the account the language picked here once the server answers with another", async () => {
    backend(signedIn, {
      settings_get: () => ({ clipboardClearSecs: 30, clipboardChoices: [30], locale: "de", launchAtLogin: "off" }),
      account_set_locale: () => ({ synced: true }),
    });
    mount(App);
    await flushPromises();
    expect(locale.value).toBe("de");
    expect(invoke).toHaveBeenCalledWith("account_set_locale", { locale: "de" });
  });

  it("leaves the account's language alone when nothing was picked here", async () => {
    backend(signedIn);
    mount(App);
    await flushPromises();
    expect(invoke.mock.calls.some(([cmd]) => cmd === "account_set_locale")).toBe(false);
  });

  it("says which global shortcuts the OS refused, never silently", async () => {
    backend(signedOut, {
      probe_status: () => ({
        probe_build: false,
        hotkeys: [
          { action: "autotype", label: "⌃⌘A", accelerator: "Control+Super+A", registered: true, error: null },
          { action: "palette", label: "⌃⌘K", accelerator: "Control+Super+K", registered: false, error: "taken" },
        ],
      }),
    });
    const w = mount(App);
    await flushPromises();
    const banner = w.get("[data-test=hotkeys-failed]");
    expect(banner.text()).toContain("⌃⌘K (Search palette)");
    expect(banner.text()).not.toContain("⌃⌘A");
    await w.get("[data-test=hotkeys-failed-dismiss]").trigger("click");
    expect(w.find("[data-test=hotkeys-failed]").exists()).toBe(false);
  });
});
