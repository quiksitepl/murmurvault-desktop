import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { ref } from "vue";

/** App updates (src-tauri updates.rs, plan Q4, Q8). Rust checks the feed; the webview never fetches. */

/** github: in-app updates (macOS); store: the Microsoft Store (Windows); none: this build doesn't update. */
export type UpdateChannel = "github" | "store" | "none";

export type UpdateStatus = {
  /** Grows with every change; a lower one is a stale snapshot. */
  revision: number;
  channel: UpdateChannel;
  /** This app's version. */
  current: string;
  /** A newer version the feed offers (github only). */
  available: string | null;
  checking: boolean;
  /** Downloading or installing; the app restarts after it. */
  installing: boolean;
};

export const updateStatus = () => invoke<UpdateStatus>("update_status");
export const checkUpdate = () => invoke<UpdateStatus>("check_update");
/** Only returns on failure: on success the app restarts. */
export const installUpdate = () => invoke<void>("install_update");
export const openStore = () => invoke<void>("update_open_store");
export const onUpdateChanged = (cb: (status: UpdateStatus) => void): Promise<UnlistenFn> =>
  listen<UpdateStatus>("update-changed", (e) => cb(e.payload));

/** The latest status from Rust, shared by every view (App keeps it current). */
export const updates = ref<UpdateStatus | null>(null);

/** Take `next` unless what is shown is newer (events and command results can arrive out of order). */
export const applyUpdate = (next: UpdateStatus) => {
  if (!updates.value || next.revision >= updates.value.revision) updates.value = next;
};

/** Start following Rust's update status; returns the unlisten function. */
export const followUpdates = async (): Promise<UnlistenFn> => {
  const off = await onUpdateChanged(applyUpdate);
  const now = await updateStatus().catch(() => null);
  if (now) applyUpdate(now);
  return off;
};
