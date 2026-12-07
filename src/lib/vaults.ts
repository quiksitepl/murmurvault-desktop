import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

/** Private and team vault ids are separate spaces: always kind + id. */
export type VaultRef = { kind: "private" | "team"; id: number };

export type TeamCan = { create: boolean; edit: boolean; delete: boolean; manageAccess: boolean };

/** One sidebar row (src-tauri vaults.rs `VaultSummary`). No key material. */
export type VaultSummary = VaultRef & {
  name: string;
  position: number;
  secretsTotal: number;
  topEnabled: boolean;
  autoLockMinutes: number;
  /** Passkeys linked to the vault (a count; which ones stays in Rust). */
  passkeys: number;
  /** Unix seconds of the last delta sync on this device. */
  syncedAt: number | null;
  team: {
    ownerName: string;
    role: string;
    permission: string;
    /** `pending` memberships can't be opened yet. */
    status: string;
    rekeyRequired: boolean;
    can: TeamCan | null;
  } | null;
};

export type VaultLists = {
  vaults: VaultSummary[];
  teamVaults: VaultSummary[];
  /** False while the server has team vaults switched off: no team UI. */
  teamAvailable: boolean;
};

export type SyncResult = { synced: boolean; syncedAt: number | null };

export type VaultsChange = { what: "lists" } | { what: "vault"; vault: VaultRef };

/** The cached lists (instant, works offline). */
export const vaultsList = () => invoke<VaultLists>("vaults_list");
/** Refresh both lists from the server, then return them. */
export const vaultsRefresh = () => invoke<VaultLists>("vaults_refresh");
/** Delta-sync one vault into the ciphertext cache. */
export const vaultSync = (vault: VaultRef) => invoke<SyncResult>("vault_sync", { vault });

export const onVaultsChanged = (cb: (change: VaultsChange) => void): Promise<UnlistenFn> =>
  listen<VaultsChange>("vaults-changed", (e) => cb(e.payload));
