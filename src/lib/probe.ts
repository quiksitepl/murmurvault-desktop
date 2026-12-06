import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

/** Typed wrappers around the debug-screen commands (src-tauri/src/commands.rs). */

export type AutoTypeStatus = {
  os: string;
  permitted: boolean;
  secure_input: boolean;
  secure_input_pid: number | null;
  integrity_level: number | null;
};

export type HotkeyStatus = {
  action: "autotype" | "palette";
  label: string;
  accelerator: string;
  registered: boolean;
  error: string | null;
};

export type ProbeStatus = {
  app_version: string;
  identifier: string;
  os: string;
  arch: string;
  debug_build: boolean;
  /** Built with the `probe` feature: typing/clipboard/capture/credential probes exist. */
  probe_build: boolean;
  autotype: AutoTypeStatus;
  hotkeys: HotkeyStatus[];
  updater: boolean;
};

export type ProbeResult = { ok: boolean; [key: string]: unknown };

export const probeStatus = () => invoke<ProbeStatus>("probe_status");
export const requestAccessibility = () => invoke<boolean>("request_accessibility");
export const setAutotypeText = (text: string) => invoke<void>("set_autotype_text", { text });
export const autotypeAfterDelay = (delayMs: number) => invoke<void>("autotype_after_delay", { delayMs });
export const validateChord = (chord: string) => invoke<ProbeResult>("validate_chord", { chord });
export const cryptoSelftest = () => invoke<ProbeResult>("crypto_selftest");
export const setCaptureExclusion = (enabled: boolean) => invoke<ProbeResult>("set_capture_exclusion", { enabled });
export const copySensitive = (text: string, clearAfterSecs: number) =>
  invoke<ProbeResult>("copy_sensitive", { text, clearAfterSecs });
export const webauthnInfo = () => invoke<ProbeResult>("webauthn_info");
export const webauthnPrfProbe = (rpId: string, prfSalt: string, credentialIds: string[]) =>
  invoke<ProbeResult>("webauthn_prf_probe", { rpId, prfSalt, credentialIds });
export const helloSignProbe = (keyName: string, challenge: string) =>
  invoke<ProbeResult>("hello_sign_probe", { keyName, challenge });

export const secureEnclaveProbe = (keyName: string) => invoke<ProbeResult>("secure_enclave_probe", { keyName });
export const secureEnclaveDelete = (keyName: string) => invoke<ProbeResult>("secure_enclave_delete", { keyName });
export const checkUpdate = () => invoke<Record<string, unknown>>("check_update");
export const installUpdate = () => invoke<Record<string, unknown>>("install_update");

export type LogEntry = { at: string; kind: string; payload: unknown };

/** Subscribes to hotkey + auto-type events from Rust. */
export const subscribe = async (onEntry: (entry: LogEntry) => void): Promise<UnlistenFn> => {
  const now = () => new Date().toISOString().slice(11, 19);
  const a = await listen("hotkey", (e) => onEntry({ at: now(), kind: "hotkey", payload: e.payload }));
  const b = await listen("autotype-result", (e) => onEntry({ at: now(), kind: "autotype", payload: e.payload }));
  return () => {
    a();
    b();
  };
};

/** Splits a textarea of credential ids (comma, space or newline separated). */
export const parseCredentialIds = (raw: string): string[] =>
  raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);

/** One JSON blob the person can paste back into the M0 report. */
export const reportBlob = (status: ProbeStatus | null, results: Record<string, unknown>): string =>
  JSON.stringify({ status, results }, null, 2);
