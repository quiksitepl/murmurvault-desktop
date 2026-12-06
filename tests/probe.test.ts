import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...args: unknown[]) => invoke(...args) }));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

import App from "../src/components/ProbePanel.vue";
import { parseCredentialIds, reportBlob, validateChord, webauthnPrfProbe } from "../src/lib/probe";

const status = {
  app_version: "0.1.0",
  identifier: "com.murmurvault.desktop.dev",
  os: "macos",
  arch: "aarch64",
  debug_build: true,
  probe_build: true,
  autotype: { os: "macos", permitted: false, secure_input: false, secure_input_pid: null, integrity_level: null },
  hotkeys: [
    { action: "autotype", label: "⌃⌘A", accelerator: "Control+Super+A", registered: true, error: null },
    { action: "palette", label: "⌃⌘K", accelerator: "Control+Super+K", registered: false, error: "taken" },
  ],
  updater: true,
};

beforeEach(() => {
  invoke.mockReset();
  invoke.mockImplementation(async (cmd: string) => {
    if (cmd === "probe_status") return status;
    if (cmd === "crypto_selftest") return { ok: true, summary: "7 records" };
    return { ok: true };
  });
});

describe("probe wrappers", () => {
  it("passes camelCase args that Tauri maps to snake_case", async () => {
    await validateChord("Ctrl+Alt+A");
    expect(invoke).toHaveBeenCalledWith("validate_chord", { chord: "Ctrl+Alt+A" });
    await webauthnPrfProbe("staging.murmurvault.com", "c2FsdA", ["a", "b"]);
    expect(invoke).toHaveBeenCalledWith("webauthn_prf_probe", {
      rpId: "staging.murmurvault.com",
      prfSalt: "c2FsdA",
      credentialIds: ["a", "b"],
    });
  });

  it("splits credential ids on commas, spaces and newlines", () => {
    expect(parseCredentialIds(" a, b\n\nc  ")).toEqual(["a", "b", "c"]);
    expect(parseCredentialIds("")).toEqual([]);
  });

  it("builds a pasteable report", () => {
    expect(JSON.parse(reportBlob(null, { x: 1 }))).toEqual({ status: null, results: { x: 1 } });
  });
});

describe("debug screen", () => {
  it("shows permission, hotkey state and runs the crypto self-test on mount", async () => {
    const w = mount(App);
    await flushPromises();
    expect(w.get("[data-test=permitted]").text()).toBe("NOT granted");
    expect(w.get("[data-test=hotkey-autotype]").text()).toContain("registered");
    expect(w.get("[data-test=hotkey-palette]").text()).toContain("FAILED");
    expect(w.get("[data-test=hotkey-palette]").text()).toContain("taken");
    expect(w.get("[data-test=results]").text()).toContain("7 records");
    expect(w.text()).toContain("passkey PRF");
    expect(w.text()).toContain("Secure Enclave");
    expect(w.text()).not.toContain("Windows Hello");
    expect(w.text()).toContain("Check for update");
  });

  it("hides the probe sections in a build without the probe feature", async () => {
    invoke.mockImplementation(async (cmd: string) =>
      cmd === "probe_status" ? { ...status, os: "windows", probe_build: false } : { ok: true },
    );
    const w = mount(App);
    await flushPromises();
    expect(w.find("[data-test=no-probe]").exists()).toBe(true);
    expect(w.text()).not.toContain("Auto-type");
    expect(w.text()).not.toContain("WebAuthn PRF");
    expect(w.text()).not.toContain("Copy all as JSON");
    // Read-only parts stay.
    expect(w.text()).toContain("Global hotkeys");
  });

  it("shows the Windows-only probes on Windows", async () => {
    invoke.mockImplementation(async (cmd: string) =>
      cmd === "probe_status" ? { ...status, os: "windows", updater: false } : { ok: true },
    );
    const w = mount(App);
    await flushPromises();
    expect(w.text()).toContain("WebAuthn PRF");
    expect(w.text()).toContain("Windows Hello");
  });
});
