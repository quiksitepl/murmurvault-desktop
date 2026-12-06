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

import SessionCard from "../src/components/SessionCard.vue";
import { isCommandError, openWeb, setLocale, signIn, type SessionStatus } from "../src/lib/session";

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

beforeEach(() => {
  invoke.mockReset();
  listeners.clear();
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

describe("SessionCard", () => {
  it("signs in, follows change events and shows errors as codes", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "session_status") return signedOut;
      if (cmd === "sign_in") throw { code: "E_AUTH_DENIED", status: 0, message: null };
      return undefined;
    });
    const w = mount(SessionCard);
    await flushPromises();
    expect(w.get("[data-test=session-state]").text()).toBe("signed out");

    await w.get("[data-test=sign-in]").trigger("click");
    await flushPromises();
    expect(w.get("[data-test=session-error]").text()).toBe("E_AUTH_DENIED");

    listeners.get("session-changed")?.({ payload: signedIn });
    await flushPromises();
    expect(w.get("[data-test=session-state]").text()).toBe("signed in");
    expect(w.text()).toContain("ada@example.com");
    expect(w.find("[data-test=sign-out]").exists()).toBe(true);
  });

  it("ignores a status older than the one shown", async () => {
    invoke.mockResolvedValue(signedOut);
    const w = mount(SessionCard);
    await flushPromises();
    listeners.get("session-changed")?.({ payload: { ...signedIn, revision: 5 } });
    await flushPromises();
    // A late event from before the sign-in must not put the old state back.
    listeners.get("session-changed")?.({ payload: { ...signedOut, revision: 4 } });
    await flushPromises();
    expect(w.get("[data-test=session-state]").text()).toBe("signed in");
  });

  it("shows why the last session ended", async () => {
    invoke.mockResolvedValue({ ...signedOut, signedOutReason: "revoked" });
    const w = mount(SessionCard);
    await flushPromises();
    expect(w.get("[data-test=signed-out-reason]").text()).toBe("revoked");
  });
});
