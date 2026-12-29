import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { errorMessage } from "./errors";
import {
  type Item,
  onKeyringChanged,
  type QuickStatus,
  quickUnlockDisable,
  quickUnlockEnable,
  quickUnlockStatus,
  type SearchHit,
  sameVault,
  vaultItems,
  vaultLock,
  vaultLockAll,
  vaultSearch,
  vaultsUnlocked,
  vaultUnlockPasskey,
  vaultUnlockPassphrase,
  vaultUnlockQuick,
} from "./unlock";
import { onVaultsChanged, type VaultLists, type VaultRef, type VaultSummary, vaultsList, vaultSync } from "./vaults";

/** Last answer wins only if it was asked last: a read returning late is dropped. */
const sequencer = () => {
  let asked = 0;
  return () => {
    const mine = ++asked;
    return () => mine === asked;
  };
};

/**
 * State of the main window while signed in: vault lists, which vaults are
 * unlocked, the selected vault's decrypted list, search across unlocked
 * vaults. Mount it once per session (the component is keyed by session):
 * nothing here outlives a sign-out.
 */
export function useVaultShell() {
  const lists = ref<VaultLists | null>(null);
  const unlocked = ref<VaultRef[]>([]);
  const selected = ref<VaultRef | null>(null);
  const items = ref<Item[]>([]);
  /** The vault `items` belong to (rows are labelled with it, never with a newer selection). */
  const itemsOf = ref<VaultRef | null>(null);
  const skipped = ref(0);
  const query = ref("");
  const hits = ref<SearchHit[]>([]);
  const selectedItem = ref<{ vault: VaultRef; id: number } | null>(null);
  const unlocking = ref(false);
  /** Quick unlock on this computer (Touch ID / Windows Hello); null until asked. */
  const quick = ref<QuickStatus | null>(null);
  /** A quick-unlock change (turn on / off) is running. */
  const quickBusy = ref(false);
  /** Vaults whose "next time?" offer was answered "Not now" (this session only). */
  const offerDismissed = ref<VaultRef[]>([]);
  /** Vaults with a sync out, one entry each: selecting another vault never skips its own sync. */
  const syncingVaults = ref<VaultRef[]>([]);
  const error = ref<string | null>(null);
  /**
   * Unlocks seen per vault (`kind:id`). A second unlock can replace the
   * first without a lock in between: views read under the old one (the
   * open entry, its revealed values) are keyed by this and go with it.
   */
  const unlocks = ref<Record<string, number>>({});
  const unlockCount = (r: VaultRef) => unlocks.value[`${r.kind}:${r.id}`] ?? 0;
  let alive = true;
  const unlisteners: Array<() => void> = [];
  const nextLists = sequencer();
  const nextItems = sequencer();
  const nextSearch = sequencer();

  const allVaults = computed<VaultSummary[]>(() =>
    lists.value ? [...lists.value.vaults, ...(lists.value.teamAvailable ? lists.value.teamVaults : [])] : [],
  );
  const current = computed(() => (selected.value ? allVaults.value.find((v) => sameVault(v, selected.value!)) : null));
  const isUnlocked = (r: VaultRef) => unlocked.value.some((u) => sameVault(u, r));
  const isSyncing = (r: VaultRef) => syncingVaults.value.some((v) => sameVault(v, r));
  /** The selected vault has a sync out (the refresh button spins for it only). */
  const syncing = computed(() => (selected.value ? isSyncing(selected.value) : false));
  const vaultName = (r: VaultRef) => allVaults.value.find((v) => sameVault(v, r))?.name ?? "";

  const show = (e: unknown) => {
    if (alive) error.value = errorMessage(e);
  };

  const clearItems = () => {
    items.value = [];
    itemsOf.value = null;
    skipped.value = 0;
  };

  const loadItems = async () => {
    const fresh = nextItems();
    const r = selected.value;
    if (!r || !isUnlocked(r)) {
      clearItems();
      return;
    }
    try {
      const answer = await vaultItems(r);
      // Still the vault on screen and still unlocked as far as this view
      // knows: a lock (or another selection) may have overtaken the answer.
      if (!alive || !fresh() || !selected.value || !sameVault(selected.value, r) || !isUnlocked(r)) return;
      items.value = [...answer.items].sort((a, b) => a.name.localeCompare(b.name));
      itemsOf.value = { kind: r.kind, id: r.id };
      skipped.value = answer.skipped;
    } catch (e) {
      if (!alive || !fresh()) return;
      clearItems();
      // Locked meanwhile: the keyring event updates the view.
      if (!(typeof e === "object" && e && (e as { code?: string }).code === "E_LOCKED")) show(e);
    }
  };

  const runSearch = async () => {
    const fresh = nextSearch();
    const q = query.value.trim();
    if (!q) {
      hits.value = [];
      return;
    }
    const found = await vaultSearch(q, 200).catch(() => [] as SearchHit[]);
    // Only vaults still unlocked as far as this view knows (a lock event may
    // have overtaken the answer).
    if (alive && fresh()) {
      // By name, as in the palette.
      hits.value = found
        .filter((h) => isUnlocked(h.vault))
        .sort(
          (a, b) =>
            a.item.name.localeCompare(b.item.name) || vaultName(a.vault).localeCompare(vaultName(b.vault)),
        );
    }
  };

  /**
   * Rows of `r` may be gone or new (lock, sync): drop its hits now, forget any
   * search still out, and ask again.
   */
  const researchWithout = (r: VaultRef) => {
    nextSearch();
    hits.value = hits.value.filter((h) => !sameVault(h.vault, r));
    void runSearch();
  };

  /**
   * A vault locked: everything decrypted from it leaves the screen now, and
   * answers asked before the lock are dropped. The reload that follows
   * fills in the rest.
   */
  const forget = (r: VaultRef) => {
    unlocked.value = unlocked.value.filter((u) => !sameVault(u, r));
    nextLists();
    researchWithout(r);
    // A list read still out for it (nothing shown yet) is stale too.
    if ((itemsOf.value && sameVault(itemsOf.value, r)) || (selected.value && sameVault(selected.value, r))) {
      nextItems();
      clearItems();
    }
    if (selectedItem.value && sameVault(selectedItem.value.vault, r)) selectedItem.value = null;
  };

  /**
   * Keep a valid selection: the previous one if it still exists, else the
   * first vault. True when it picked another vault (which then syncs, as a
   * click would).
   */
  const reselect = () => {
    const vaults = allVaults.value;
    if (selected.value && vaults.some((v) => sameVault(v, selected.value!))) return false;
    const first = vaults[0];
    selected.value = first ? { kind: first.kind, id: first.id } : null;
    selectedItem.value = null;
    return selected.value !== null;
  };

  /** The lists and what is unlocked, from the cache. False when a newer read took over. */
  const reloadLists = async () => {
    const fresh = nextLists();
    try {
      const [l, u] = await Promise.all([vaultsList(), vaultsUnlocked()]);
      if (!alive || !fresh()) return false;
      // An invitation accepted on the web turns active with nothing synced
      // yet: it gets its first sync, as a newly picked vault does.
      const wasPending = current.value?.team?.status === "pending";
      lists.value = l;
      unlocked.value = u;
      const accepted = wasPending && !!current.value && current.value.team?.status !== "pending";
      if (reselect() || accepted) void sync();
    } catch (e) {
      // A newer reload answered meanwhile: its outcome stands.
      if (!alive || !fresh()) return false;
      show(e);
    }
    return true;
  };

  const reload = async () => {
    if (await reloadLists()) await Promise.all([loadItems(), runSearch()]);
  };

  /** Pull the selected vault's latest rows into the cache (the keyring re-indexes). */
  const sync = async () => {
    const r = selected.value;
    // A pending invitation has nothing to sync until it's accepted on the web.
    if (!r || isSyncing(r) || current.value?.team?.status === "pending") return;
    const mine = { kind: r.kind, id: r.id };
    syncingVaults.value = [...syncingVaults.value, mine];
    try {
      await vaultSync(mine);
    } catch (e) {
      if (alive && selected.value && sameVault(selected.value, mine)) show(e);
    } finally {
      if (alive) syncingVaults.value = syncingVaults.value.filter((v) => !sameVault(v, mine));
    }
  };

  const select = (r: VaultRef) => {
    if (selected.value && sameVault(selected.value, r)) return;
    selected.value = { kind: r.kind, id: r.id };
    selectedItem.value = null;
    error.value = null;
    // The previous vault's rows never show under the new one while it loads.
    nextItems();
    clearItems();
    void loadItems();
    void sync();
  };

  /** One unlock at a time for the selected vault; any outcome reloads the view. */
  const runUnlock = async (how: (r: VaultRef) => Promise<void>) => {
    const r = selected.value;
    if (!r || unlocking.value) return;
    unlocking.value = true;
    error.value = null;
    try {
      await how({ kind: r.kind, id: r.id });
    } catch (e) {
      show(e);
    } finally {
      if (alive) unlocking.value = false;
    }
    await reload();
  };

  /** The passphrase goes straight to Rust; the caller clears its field. */
  const unlock = (passphrase: string) => runUnlock((r) => vaultUnlockPassphrase(r, passphrase));
  /** The OS passkey prompt; the PRF output never leaves Rust. */
  const unlockPasskey = () => runUnlock(vaultUnlockPasskey);
  /**
   * Touch ID / Windows Hello. A stale or invalidated enrolment is dropped in
   * Rust: the status is asked again either way.
   */
  const unlockQuick = async (prompt: string) => {
    await runUnlock((r) => vaultUnlockQuick(r, prompt));
    await loadQuick();
  };

  const loadQuick = async () => {
    try {
      const status = await quickUnlockStatus();
      if (alive) quick.value = status;
    } catch {
      if (alive) quick.value = null;
    }
  };
  /** Quick unlock can be used on this computer now. */
  const quickAvailable = computed(() => !!quick.value?.available && quick.value.method !== null);
  const quickOn = (r: VaultRef) => !!quick.value?.enrolled.some((v) => sameVault(v, r));
  /** Offer quick unlock for the open vault: usable, not on, not declined. */
  const quickOffered = computed(
    () =>
      !!selected.value &&
      quickAvailable.value &&
      isUnlocked(selected.value) &&
      !quickOn(selected.value) &&
      !offerDismissed.value.some((v) => sameVault(v, selected.value!)),
  );

  const changeQuick = async (change: (r: VaultRef) => Promise<void>, r: VaultRef | null = selected.value) => {
    if (!r || quickBusy.value) return;
    quickBusy.value = true;
    error.value = null;
    try {
      await change({ kind: r.kind, id: r.id });
    } catch (e) {
      show(e);
    } finally {
      if (alive) quickBusy.value = false;
    }
    await loadQuick();
  };
  /** Turn quick unlock on for the open vault (the OS prompts). */
  const enableQuick = (prompt: string) => changeQuick((r) => quickUnlockEnable(r, prompt));
  /** Turn it off for the selected vault (no prompt). */
  const disableQuick = () => changeQuick(quickUnlockDisable);
  /** The same for any vault (Settings): on needs it unlocked. */
  const enableQuickFor = (r: VaultRef, prompt: string) => changeQuick((v) => quickUnlockEnable(v, prompt), r);
  const disableQuickFor = (r: VaultRef) => changeQuick(quickUnlockDisable, r);
  const dismissOffer = () => {
    const r = selected.value;
    if (r) offerDismissed.value = [...offerDismissed.value, { kind: r.kind, id: r.id }];
  };

  const lock = async () => {
    if (selected.value) await vaultLock(selected.value).catch(show);
  };
  const lockAll = () => vaultLockAll().catch(show);

  const setQuery = (q: string) => {
    query.value = q;
    void runSearch();
  };

  const openItem = (vault: VaultRef, id: number) => {
    selectedItem.value = { vault: { kind: vault.kind, id: vault.id }, id };
  };
  /** Nothing selected in the detail column (the entry was deleted). */
  const clearItem = () => {
    selectedItem.value = null;
  };
  const shownItem = computed<{ vault: VaultRef; item: Item } | null>(() => {
    const s = selectedItem.value;
    if (!s || !isUnlocked(s.vault)) return null;
    const fromList = itemsOf.value && sameVault(itemsOf.value, s.vault) ? items.value : [];
    const fromHits = hits.value.filter((h) => sameVault(h.vault, s.vault)).map((h) => h.item);
    const item = [...fromList, ...fromHits].find((i) => i.id === s.id);
    return item ? { vault: s.vault, item } : null;
  });

  onMounted(async () => {
    const listen = async (p: Promise<() => void>) => {
      const off = await p;
      if (alive) unlisteners.push(off);
      else off();
    };
    await listen(
      onKeyringChanged((change) => {
        if (change.what === "locked") forget(change.vault);
        else {
          const k = `${change.vault.kind}:${change.vault.id}`;
          unlocks.value = { ...unlocks.value, [k]: (unlocks.value[k] ?? 0) + 1 };
        }
        void reload();
      }),
    );
    await listen(
      onVaultsChanged((change) => {
        if (change.what === "lists") {
          void reload();
          return;
        }
        // Rows of the synced vault may be gone, changed or new: drop what is
        // shown from it (list, hits and so the open entry) until the fresh
        // answers arrive. The open entry comes back only if they still hold it.
        const r = change.vault;
        researchWithout(r);
        if (itemsOf.value && sameVault(itemsOf.value, r)) {
          nextItems();
          clearItems();
        }
        if (selected.value && sameVault(r, selected.value)) void loadItems();
        // The sync also brought the vault's entry count and name.
        void reloadLists();
      }),
    );
    // The first list selects a vault, which syncs it.
    await Promise.all([reload(), loadQuick()]);
  });
  onBeforeUnmount(() => {
    alive = false;
    unlisteners.forEach((off) => off());
  });

  return {
    lists,
    allVaults,
    unlocked,
    selected,
    current,
    items,
    itemsOf,
    skipped,
    query,
    hits,
    shownItem,
    unlocking,
    syncing,
    error,
    quick,
    quickBusy,
    quickAvailable,
    quickOn,
    quickOffered,
    isUnlocked,
    unlockCount,
    vaultName,
    select,
    unlock,
    unlockPasskey,
    unlockQuick,
    enableQuick,
    disableQuick,
    enableQuickFor,
    disableQuickFor,
    dismissOffer,
    lock,
    lockAll,
    sync,
    setQuery,
    openItem,
    clearItem,
    reload,
  };
}
