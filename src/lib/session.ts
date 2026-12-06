import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

/** Typed wrappers around the account session commands (src-tauri/src/account.rs). */

/** MeResource (`GET /api/v1/me`). */
export type Me = {
  id: number;
  name: string;
  email: string;
  locale: string | null;
  has_passkeys: boolean;
  features: string[];
};

export type SessionStatus = {
  state: "signedOut" | "signedIn";
  me: Me | null;
  /** 423: account scheduled for deletion on the web. */
  frozenUntil: string | null;
  /** 426: this version is below the server minimum. */
  upgradeRequired: boolean;
  signedOutReason: "revoked" | "remoteRevokeFailed" | null;
  /** Server host this build talks to. */
  server: string;
  signingIn: boolean;
};

/** A failed command: stable code, HTTP status (0 = local), server message for display only. */
export type CommandError = { code: string; status: number; message: string | null };

export const isCommandError = (e: unknown): e is CommandError =>
  typeof e === "object" && e !== null && typeof (e as CommandError).code === "string";

export type SignInPages = {
  lang: string;
  successTitle: string;
  successBody: string;
  deniedTitle: string;
  deniedBody: string;
  invalidTitle: string;
  invalidBody: string;
};

export const sessionStatus = () => invoke<SessionStatus>("session_status");
export const signIn = (pages?: SignInPages) => invoke<SessionStatus>("sign_in", { pages: pages ?? null });
export const signInCancel = () => invoke<void>("sign_in_cancel");
export const signOut = () => invoke<SessionStatus>("sign_out");
export const sessionRefresh = () => invoke<SessionStatus>("session_refresh");
export const setLocale = (locale: "en" | "pl" | "de") => invoke<void>("set_locale", { locale });
/** Opens a page of this build's own server (path must start with "/"). */
export const openWeb = (path: string) => invoke<void>("open_web", { path });

export const onSessionChanged = (cb: (status: SessionStatus) => void): Promise<UnlistenFn> =>
  listen<SessionStatus>("session-changed", (e) => cb(e.payload));
