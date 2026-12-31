import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { onBeforeUnmount, onMounted, ref } from "vue";
import { t } from "./i18n";
import { vaultIdleLeft, vaultsTouch } from "./unlock";
import type { VaultRef } from "./vaults";

/** Relabel the tray menu in the UI's language (src-tauri shell.rs). */
export const pushTrayLabels = () =>
  invoke<void>("tray_labels", {
    labels: { open: t("Open MurmurVault"), lockAll: t("Lock all vaults"), quit: t("Quit MurmurVault") },
  }).catch(() => {});

/** How often input restarts the auto-lock timers: well under the shortest limit (one minute). */
export const TOUCH_EVERY_MS = 5_000;

/**
 * Input in this window is activity for every unlocked vault (plan Q11): their idle timers
 * restart, at most once per `TOUCH_EVERY_MS`. Rust locks a vault already past its limit instead.
 */
export const createToucher = (now: () => number = Date.now) => {
  let last: number | null = null;
  return () => {
    const at = now();
    // A clock set back must not silence it.
    if (last !== null && at >= last && at - last < TOUCH_EVERY_MS) return;
    last = at;
    void vaultsTouch().catch(() => {});
  };
};

/**
 * Count input in this window as activity while the calling component is mounted. Clicks, keys and
 * scrolling only: a pointer resting on (or passing over) the window is nobody using it.
 */
export const useActivity = () => {
  const touch = createToucher();
  const events = ["pointerdown", "keydown", "wheel"] as const;
  const how = { capture: true, passive: true };
  onMounted(() => events.forEach((e) => window.addEventListener(e, touch, how)));
  onBeforeUnmount(() => events.forEach((e) => window.removeEventListener(e, touch, how)));
};

/** How long before an idle lock unsaved typing is warned about; half the limit when that is short. */
export const WARN_BEFORE_MS = 60_000;
/** How often the time left is asked for: while nothing is close, and while the warning shows. */
const ASK_EVERY_MS = 10_000;
const ASK_WARNED_MS = 1_000;

/**
 * Whether to warn that `vault` is about to idle out while `unsaved()`. Rust holds the timer: this
 * only asks how much is left (asking is not activity), so input anywhere in the app, or a changed
 * limit, takes the warning away again.
 */
export const useLockWarning = (vault: VaultRef, unsaved: () => boolean) => {
  const warned = ref(false);
  let asked = 0;
  let alive = true;
  let timer: ReturnType<typeof setTimeout> | undefined;

  const check = async () => {
    clearTimeout(timer);
    const mine = ++asked;
    let next = ASK_EVERY_MS;
    try {
      const idle = await vaultIdleLeft(vault);
      if (!alive || mine !== asked) return;
      if (!idle) {
        // Locked: the keyring event closes the view.
        warned.value = false;
        return;
      }
      const early = idle.leftMs - Math.min(WARN_BEFORE_MS, idle.limitMs / 2);
      warned.value = early <= 0 && unsaved();
      if (early <= 0) next = ASK_WARNED_MS;
      else next = Math.min(Math.max(early, ASK_WARNED_MS), ASK_EVERY_MS);
    } catch {
      if (!alive || mine !== asked) return;
    }
    timer = setTimeout(() => void check(), next);
  };
  /** "Stay unlocked": activity now, whatever the throttle says. */
  const stay = async () => {
    await vaultsTouch().catch(() => {});
    if (alive) await check();
  };
  // Timers slow down in a hidden window: ask as soon as it is back.
  const back = () => void check();

  onMounted(() => {
    window.addEventListener("focus", back);
    document.addEventListener("visibilitychange", back);
    void check();
  });
  onBeforeUnmount(() => {
    alive = false;
    clearTimeout(timer);
    window.removeEventListener("focus", back);
    document.removeEventListener("visibilitychange", back);
  });
  return { warned, stay };
};

/**
 * Quit was held because a copied secret couldn't be cleared from the
 * clipboard (another app keeps it open). The next quit goes through.
 */
export const onClipboardClearFailed = (cb: () => void): Promise<UnlistenFn> =>
  listen("clipboard-clear-failed", () => cb());

/**
 * A copy stopped after it had already cleared the clipboard (what was
 * there before is gone). Said app-wide: the view that asked may be gone.
 */
export const onCopyClearedClipboard = (cb: () => void): Promise<UnlistenFn> =>
  listen("clipboard-cleared", () => cb());
