import { invoke } from "@tauri-apps/api/core";
import type { App } from "vue";
import { isCommandError } from "./session";

/**
 * Crash reports from the webview (plan Q18): an error code only, never a message, a stack or a
 * value. Rust drops it unless the person opted in (Settings) and sends it (src-tauri crash.rs).
 */

const CODE = /^E_[A-Z0-9_]{1,62}$/;

/** Built-in error types worth telling apart; anything else is `E_UI_EXCEPTION`. */
const NAMES: Record<string, string> = {
  TypeError: "E_UI_TYPE_ERROR",
  RangeError: "E_UI_RANGE_ERROR",
  ReferenceError: "E_UI_REFERENCE_ERROR",
  SyntaxError: "E_UI_SYNTAX_ERROR",
};

export const errorCode = (e: unknown): string => {
  if (isCommandError(e) && CODE.test(e.code)) return e.code;
  if (e instanceof Error && Object.hasOwn(NAMES, e.name)) return NAMES[e.name]!;
  return "E_UI_EXCEPTION";
};

/** At most this many taken per window and run: a loop of errors is one problem. */
const LIMIT = 10;
let sent = 0;

export const reportError = (e: unknown) => {
  if (sent >= LIMIT) return;
  // Counted only when Rust took it (reports on): errors before an opt-in don't use up the limit.
  void invoke<boolean>("crash_report", { code: errorCode(e) })
    .then((taken) => {
      if (taken) sent++;
    })
    .catch(() => {});
};

/** Uncaught errors of this window: Vue's, the page's and unhandled promise rejections. */
export const installCrashReports = (app: App) => {
  const before = app.config.errorHandler;
  app.config.errorHandler = (e, instance, info) => {
    reportError(e);
    if (before) before(e, instance, info);
    else console.error(e);
  };
  window.addEventListener("error", (ev) => reportError(ev.error));
  window.addEventListener("unhandledrejection", (ev) => reportError(ev.reason));
};

/** Tests only. */
export const resetCrashReportsForTests = () => {
  sent = 0;
};
