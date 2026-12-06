import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { errorMessage } from "./errors";
import {
  type Item,
  onKeyringChanged,
  type SearchHit,
  sameVault,
  vaultItems,
  vaultLock,
  vaultLockAll,
  vaultSearch,
  vaultsUnlocked,
  vaultUnlockPassphrase,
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
  const skipped = ref(0);
  const query = ref("");
  const hits = ref<SearchHit[]>([]);
  const selectedItem = ref<{ vault: VaultRef; id: number } | null>(null);
  const unlocking = ref(false);
  const syncing = ref(false);
  const error = ref<string | null>(null);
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
  const vaultName = (r: VaultRef) => allVaults.value.find((v) => sameVault(v, r))?.name ?? "";

  const show = (e: unknown) => {
    if (alive) error.value = errorMessage(e);
  };

  const loadItems = async () => {
    const fresh = nextItems();
    const r = selected.value;
    if (!r || !isUnlocked(r)) {
      items.value = [];
      skipped.value = 0;
      return;
    }
    try {
      const answer = await vaultItems(r);
      if (!alive || !fresh()) return;
      items.value = [...answer.items].sort((a, b) => a.name.localeCompare(b.name));
      skipped.value = answer.skipped;
    } catch (e) {
      if (!alive || !fresh()) return;
      items.value = [];
      skipped.value = 0;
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
    if (alive && fresh()) hits.value = found;
  };

  /** Keep a valid selection: the previous one if it still exists, else the first vault. */
  const reselect = () => {
    const vaults = allVaults.value;
    if (selected.value && vaults.some((v) => sameVault(v, selected.value!))) return;
    const first = vaults[0];
    selected.value = first ? { kind: first.kind, id: first.id } : null;
    selectedItem.value = null;
  };

  const reload = async () => {
    const fresh = nextLists();
    try {
      const [l, u] = await Promise.all([vaultsList(), vaultsUnlocked()]);
      if (!alive || !fresh()) return;
      lists.value = l;
      unlocked.value = u;
      reselect();
    } catch (e) {
      show(e);
    }
    await Promise.all([loadItems(), runSearch()]);
  };

  /** Pull the selected vault's latest rows into the cache (the keyring re-indexes). */
  const sync = async () => {
    const r = selected.value;
    // A pending invitation has nothing to sync until it's accepted on the web.
    if (!r || syncing.value || current.value?.team?.status === "pending") return;
    syncing.value = true;
    try {
      await vaultSync(r);
    } catch (e) {
      if (alive && selected.value && sameVault(selected.value, r)) show(e);
    } finally {
      if (alive) syncing.value = false;
    }
  };

  const select = (r: VaultRef) => {
    if (selected.value && sameVault(selected.value, r)) return;
    selected.value = { kind: r.kind, id: r.id };
    selectedItem.value = null;
    error.value = null;
    void loadItems();
    void sync();
  };

  /** The passphrase goes straight to Rust; the caller clears its field. */
  const unlock = async (passphrase: string) => {
    const r = selected.value;
    if (!r || unlocking.value) return;
    unlocking.value = true;
    error.value = null;
    try {
      await vaultUnlockPassphrase(r, passphrase);
    } catch (e) {
      show(e);
    } finally {
      if (alive) unlocking.value = false;
    }
    await reload();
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
  const shownItem = computed<{ vault: VaultRef; item: Item } | null>(() => {
    const s = selectedItem.value;
    if (!s || !isUnlocked(s.vault)) return null;
    const fromList = selected.value && sameVault(selected.value, s.vault) ? items.value : [];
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
    await listen(onKeyringChanged(() => void reload()));
    await listen(
      onVaultsChanged((change) => {
        if (change.what === "lists") void reload();
        else if (selected.value && sameVault(change.vault, selected.value)) void loadItems();
      }),
    );
    await reload();
    void sync();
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
    skipped,
    query,
    hits,
    shownItem,
    unlocking,
    syncing,
    error,
    isUnlocked,
    vaultName,
    select,
    unlock,
    lock,
    lockAll,
    sync,
    setQuery,
    openItem,
    reload,
  };
}
