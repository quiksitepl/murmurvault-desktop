import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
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

/**
 * The consent this window knows of (Rust's count of its changes), told by Rust when it changes. An
 * error is reported under the one known when it was caught, and Rust drops it unless that one still
 * holds. Unknown until Rust has said: nothing is reported.
 */
let consent: number | null = null;
const know = (n: number) => {
  consent = Math.max(consent ?? 0, n);
};

export const reportError = (e: unknown) => {
  if (consent === null || sent >= LIMIT) return;
  // A slot is taken before asking (a burst can't pass the limit) and given back when Rust didn't
  // take the report (reports off): errors before an opt-in don't use up the limit.
  sent++;
  const giveBack = () => {
    sent--;
  };
  void invoke<boolean>("crash_report", { code: errorCode(e), under: consent })
    .then((taken) => {
      if (!taken) giveBack();
    })
    .catch(giveBack);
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
  // Listening first, so no change is missed between asking and listening.
  void listen<number>("crash-consent", (ev) => know(ev.payload))
    .then(() => invoke<number>("crash_consent"))
    .then(know)
    .catch(() => {});
};

/** Tests only. */
export const resetCrashReportsForTests = (known: number | null = 0) => {
  sent = 0;
  consent = known;
};
