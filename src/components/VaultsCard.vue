<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from "vue";
import { isCommandError, onSessionChanged } from "../lib/session";
import { onVaultsChanged, type VaultLists, type VaultRef, vaultSync, vaultsList, vaultsRefresh } from "../lib/vaults";

// M1 debug card: cached lists + manual refresh/sync until the vault UI
// replaces it.
const lists = ref<VaultLists | null>(null);
const error = ref<string | null>(null);
const unlisteners: Array<() => void> = [];
// Bumped on every session change: an answer to a request sent before it
// belongs to the previous account and is dropped.
let epoch = 0;
// Session events can arrive out of order: only a newer one counts.
let sessionRevision = -1;

// Every list read gets a number: an older read that answers late never
// replaces a newer one (e.g. a vault dropped in between).
let reads = 0;
let shown = 0;

const act = async (fn: () => Promise<unknown>) => {
  const mine = epoch;
  error.value = null;
  try {
    await fn();
    const read = ++reads;
    const next = await vaultsList();
    if (mine === epoch && read > shown) {
      shown = read;
      lists.value = next;
    }
  } catch (e) {
    if (mine === epoch) {
      error.value = isCommandError(e) ? `${e.code}${e.status ? ` (HTTP ${e.status})` : ""}` : String(e);
    }
  }
};

const synced = (at: number | null) => (at ? new Date(at * 1000).toLocaleTimeString() : "never");
const sync = (r: VaultRef) => act(() => vaultSync({ kind: r.kind, id: r.id }));

onMounted(async () => {
  unlisteners.push(await onVaultsChanged(() => void act(async () => {})));
  unlisteners.push(
    await onSessionChanged((status) => {
      if (status.revision <= sessionRevision) return;
      sessionRevision = status.revision;
      epoch += 1;
      lists.value = null;
      error.value = null;
      if (status.state === "signedIn") void act(async () => {});
    }),
  );
  await act(async () => {});
});
onBeforeUnmount(() => unlisteners.forEach((u) => u()));
</script>

<template>
  <section class="card" data-test="vaults-card">
    <h2>Vaults (cache)</h2>
    <ul v-if="lists" class="space-y-1">
      <li v-for="v in lists.vaults" :key="`p${v.id}`" data-test="vault-row" class="flex items-center gap-2">
        <span class="flex-1">{{ v.name }} · {{ v.secretsTotal }} · synced {{ synced(v.syncedAt) }}</span>
        <button @click="sync(v)">Sync</button>
      </li>
      <template v-if="lists.teamAvailable">
        <li v-for="v in lists.teamVaults" :key="`t${v.id}`" data-test="team-vault-row" class="flex items-center gap-2">
          <span class="flex-1">
            {{ v.name }} ({{ v.team?.ownerName }}, {{ v.team?.permission }}) · {{ v.secretsTotal }} · synced
            {{ synced(v.syncedAt) }}
          </span>
          <button @click="sync(v)">Sync</button>
        </li>
      </template>
    </ul>
    <p v-if="error" class="mt-2 text-red-400" data-test="vaults-error">{{ error }}</p>
    <div class="mt-3 flex gap-2">
      <button data-test="vaults-refresh" @click="act(vaultsRefresh)">Refresh lists</button>
    </div>
  </section>
</template>
