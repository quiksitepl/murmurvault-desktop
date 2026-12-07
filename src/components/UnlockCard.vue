<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from "vue";
import { isCommandError } from "../lib/session";
import {
  type Item,
  type LockReason,
  onKeyringChanged,
  type SearchHit,
  sameVault,
  vaultItems,
  vaultLock,
  vaultLockAll,
  vaultSearch,
  vaultsUnlocked,
  vaultTouch,
  vaultUnlockPassphrase,
} from "../lib/unlock";
import { onVaultsChanged, type VaultRef, type VaultSummary, vaultsList } from "../lib/vaults";

// M1 debug card: unlock / lock / list / search until the vault UI
// replaces it. The passphrase goes straight to Rust and is cleared here.
const vaults = ref<VaultSummary[]>([]);
const unlocked = ref<VaultRef[]>([]);
const selected = ref<VaultRef | null>(null);
const items = ref<Item[]>([]);
/** The vault `items` came from: they're dropped with it, whatever is selected. */
let itemsOf: VaultRef | null = null;
const passphrase = ref("");
const query = ref("");
const hits = ref<SearchHit[]>([]);
const error = ref<string | null>(null);
const lastLock = ref<LockReason | null>(null);
const busy = ref(false);
const unlisteners: Array<() => void> = [];
// Only the answer to the latest request is shown: one asked before a lock
// or a sync never lands after it.
let reloads = 0;
let searches = 0;

const show = (e: unknown) => {
  error.value = isCommandError(e) ? e.code : String(e);
};
const isUnlocked = (r: VaultRef) => unlocked.value.some((u) => sameVault(u, r));

const reload = async () => {
  const mine = ++reloads;
  try {
    const lists = await vaultsList();
    const open = await vaultsUnlocked();
    const r = selected.value;
    const list = r && open.some((u) => sameVault(u, r)) ? (await vaultItems(r)).items : [];
    if (mine !== reloads) return;
    vaults.value = [...lists.vaults, ...(lists.teamAvailable ? lists.teamVaults : [])];
    unlocked.value = open;
    items.value = list;
    itemsOf = list.length && r ? { kind: r.kind, id: r.id } : null;
  } catch (e) {
    if (mine === reloads) show(e);
  }
};

/** Activity in an unlocked vault restarts its idle timer (at most every 10 s). */
let lastTouch = 0;
const touch = (r: VaultRef | null) => {
  if (!r || !isUnlocked(r) || Date.now() - lastTouch < 10_000) return;
  lastTouch = Date.now();
  void vaultTouch(r).catch(() => {});
};

const select = async (r: VaultRef) => {
  selected.value = { kind: r.kind, id: r.id };
  error.value = null;
  // The previous vault's names never stay on screen under this one.
  items.value = [];
  itemsOf = null;
  touch(r);
  await reload();
};

const unlock = async () => {
  if (!selected.value || busy.value) return;
  busy.value = true;
  error.value = null;
  const secret = passphrase.value;
  passphrase.value = "";
  try {
    await vaultUnlockPassphrase(selected.value, secret);
  } catch (e) {
    show(e);
  } finally {
    busy.value = false;
    await reload();
  }
};

const lock = async () => {
  if (selected.value) await vaultLock(selected.value).catch(show);
  await reload();
};

/** Re-run the search (after a lock or sync too: no activity of its own). */
/** Typing in the search box is activity in the open vault. */
const typed = () => {
  touch(selected.value);
  void search();
};

const search = async () => {
  const mine = ++searches;
  const found = query.value.trim() ? await vaultSearch(query.value).catch(() => []) : [];
  if (mine === searches) hits.value = found;
};

/** What was decrypted from `r` leaves the screen now; fresh answers follow. */
const drop = (r: VaultRef) => {
  // Answers asked before this event are stale.
  reloads++;
  searches++;
  hits.value = hits.value.filter((h) => !sameVault(h.vault, r));
  if (itemsOf && sameVault(itemsOf, r)) {
    items.value = [];
    itemsOf = null;
  }
};

onMounted(async () => {
  unlisteners.push(
    await onKeyringChanged((change) => {
      if (change.what === "locked") {
        lastLock.value = change.reason;
        drop(change.vault);
      }
      void reload();
      void search();
    }),
  );
  unlisteners.push(
    await onVaultsChanged((change) => {
      // Rows may be gone (deleted, access narrowed): re-ask both.
      if (change.what === "vault") drop(change.vault);
      void reload();
      void search();
    }),
  );
  await reload();
});
onBeforeUnmount(() => unlisteners.forEach((u) => u()));
</script>

<template>
  <section class="card" data-test="unlock-card">
    <h2>Unlock (debug)</h2>
    <ul class="space-y-1">
      <li v-for="v in vaults" :key="`${v.kind}${v.id}`" class="flex items-center gap-2">
        <button data-test="unlock-select" @click="select(v)">
          {{ v.name }} ({{ v.kind }}) —
          {{ isUnlocked(v) ? "unlocked" : "locked" }}
        </button>
      </li>
    </ul>
    <div v-if="selected" class="mt-3 space-y-2">
      <form v-if="!isUnlocked(selected)" class="flex gap-2" @submit.prevent="unlock">
        <input
          v-model="passphrase"
          data-test="unlock-passphrase"
          type="password"
          autocomplete="off"
          placeholder="Vault passphrase"
        />
        <button data-test="unlock-submit" type="submit" :disabled="busy">Unlock</button>
      </form>
      <template v-else>
        <button data-test="unlock-lock" @click="lock">Lock</button>
        <ul data-test="unlock-items">
          <li v-for="i in items" :key="i.id">{{ i.name }} · {{ i.type }} · {{ i.tier }}</li>
        </ul>
      </template>
    </div>
    <div class="mt-3 flex gap-2">
      <input v-model="query" data-test="unlock-search" placeholder="Search unlocked vaults" @input="typed" />
      <button @click="vaultLockAll().then(reload)">Lock all</button>
    </div>
    <ul data-test="unlock-hits">
      <li v-for="h in hits" :key="`${h.vault.kind}${h.vault.id}-${h.item.id}`">
        {{ h.item.name }}
      </li>
    </ul>
    <p v-if="lastLock" data-test="unlock-last-lock">last lock: {{ lastLock }}</p>
    <p v-if="error" class="text-red-400" data-test="unlock-error">
      {{ error }}
    </p>
  </section>
</template>
