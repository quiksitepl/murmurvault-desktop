import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { t } from "./i18n";
import type { VaultRef } from "./vaults";

/**
 * Security activity (src-tauri activity.rs, plan Q23): the account's sign-ins and changes, shown
 * once the person confirmed it is them. Rust holds the gate; a page asked without it answers
 * `E_ACTIVITY_LOCKED`.
 */

export type SecurityEvent = {
  id: number;
  event: string;
  ip: string | null;
  userAgent: string | null;
  meta: Record<string, unknown> | null;
  createdAt: string | null;
};

export type ActivityPage = { events: SecurityEvent[]; nextPage: number | null };

/** Touch ID / Windows Hello of a vault with quick unlock on, or a vault's passphrase. */
export type GateConfirm =
  | { method: "quick"; vault: VaultRef; prompt: string }
  | { method: "passphrase"; vault: VaultRef; passphrase: string };

export const securityActivityConfirm = (confirm: GateConfirm) => invoke<void>("security_activity_confirm", { confirm });
export const securityActivity = (page: number) => invoke<ActivityPage>("security_activity", { page });
export const securityActivityClose = () => invoke<void>("security_activity_close");
/** Rust closed the activity (every vault locked at once): ask again before showing it. */
export const onSecurityActivityClosed = (cb: () => void): Promise<UnlistenFn> =>
  listen("security-activity-closed", () => cb());

/**
 * Labels for SecurityEvent::* (murmurvault app/Models/SecurityEvent.php), the web's and the mobile
 * app's English, so pl/de match. An unknown event (a newer server) shows its machine name, like the
 * web.
 */
const LABELS: Record<string, () => string> = {
  "login.succeeded": () => t("Signed in"),
  "login.failed": () => t("Failed sign-in attempt"),
  "password.changed": () => t("Account password changed"),
  "password.reset": () => t("Password reset via email link"),
  "email.changed": () => t("Account email changed"),
  "two_factor.enabled": () => t("Two-factor authentication enabled"),
  "two_factor.disabled": () => t("Two-factor authentication disabled"),
  "sessions.revoked": () => t("Other browser sessions signed out"),
  "vault.created": () => t("Vault created"),
  "vault.deleted": () => t("Vault deleted"),
  "vault.passphrase_changed": () => t("Vault passphrase changed"),
  "vault.passkey_linked": () => t("Passkey linked to vault"),
  "vault.passkey_unlinked": () => t("Passkey unlinked from vault"),
  "vault.reveal_window_opened": () => t("Top-secret reveal window opened"),
  "account.deletion_scheduled": () => t("Account deletion scheduled"),
  "account.deletion_cancelled": () => t("Account deletion cancelled"),
  "token.issued": () => t("App signed in on a device"),
  "token.revoked": () => t("App signed out on a device"),
  "team_vault.created": () => t("Team vault created"),
  "team_vault.deleted": () => t("Team vault deleted"),
  "team_vault.invitation_sent": () => t("Team vault invitation sent"),
  "team_vault.invitation_revoked": () => t("Team vault invitation cancelled"),
  "team_vault.invitation_accepted": () => t("Team vault invitation accepted"),
  "team_vault.member_confirmed": () => t("Team vault access confirmed"),
  "team_vault.access_changed": () => t("Team vault access changed"),
  "team_vault.access_removed": () => t("Team vault access removed"),
  "team_vault.member_left": () => t("Left a team vault"),
  "team_vault.ownership_transferred": () => t("Team vault ownership transferred"),
  "team_vault.rekeyed": () => t("Team vault keys rotated"),
};

/** Events that weaken the account or remove access (the web flags the same set). */
const SENSITIVE = new Set([
  "login.failed",
  "password.changed",
  "password.reset",
  "email.changed",
  "two_factor.disabled",
  "vault.deleted",
  "vault.passphrase_changed",
  "vault.passkey_unlinked",
  "account.deletion_scheduled",
  "token.issued",
  "team_vault.deleted",
  "team_vault.invitation_sent",
  "team_vault.member_confirmed",
  "team_vault.access_changed",
  "team_vault.access_removed",
  "team_vault.ownership_transferred",
]);

/** Own keys only: a name like "constructor" must not hit Object.prototype. */
export const eventLabel = (event: string): string =>
  Object.hasOwn(LABELS, event) ? LABELS[event]!() : event;

export const isSensitiveEvent = (event: string): boolean => SENSITIVE.has(event);

const text = (value: unknown): string | null => (typeof value === "string" && value !== "" ? value : null);

/** The web's detail line: from → to, vault, email, device, passkey, IP, then the time. */
export const eventDetail = (e: SecurityEvent, formatDate: (iso: string) => string): string => {
  const parts: string[] = [];
  const meta = e.meta ?? {};
  const from = text(meta.from);
  const to = text(meta.to);
  if (from && to) parts.push(`${from} → ${to}`);
  const vault = text(meta.vault);
  if (vault) parts.push(vault);
  const email = text(meta.email);
  if (email) parts.push(email);
  const device = text(meta.device);
  if (device) parts.push(device);
  const passkey = text(meta.passkey);
  if (passkey) parts.push(t('passkey ":name"', { name: passkey }));
  if (e.ip) parts.push(e.ip);
  if (e.createdAt) parts.push(formatDate(e.createdAt));
  return parts.join(" · ");
};
