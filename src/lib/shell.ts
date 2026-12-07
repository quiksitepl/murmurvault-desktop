import { invoke } from "@tauri-apps/api/core";
import { t } from "./i18n";
import { vaultTouch } from "./unlock";
import type { VaultRef } from "./vaults";

/** Relabel the tray menu in the UI's language (src-tauri shell.rs). */
export const pushTrayLabels = () =>
  invoke<void>("tray_labels", {
    labels: { open: t("Open MurmurVault"), lockAll: t("Lock all vaults"), quit: t("Quit MurmurVault") },
  }).catch(() => {});

/** How often activity in one vault restarts its auto-lock timer. */
export const TOUCH_EVERY_MS = 10_000;

/**
 * Activity in an open vault restarts its idle timer (plan Q11), at most
 * once per `TOUCH_EVERY_MS` per vault.
 */
export const createToucher = (now: () => number = Date.now) => {
  const last = new Map<string, number>();
  return (vault: VaultRef | null) => {
    if (!vault) return;
    const key = `${vault.kind}:${vault.id}`;
    const at = now();
    if (at - (last.get(key) ?? -Infinity) < TOUCH_EVERY_MS) return;
    last.set(key, at);
    void vaultTouch(vault).catch(() => {});
  };
};
