<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from "vue";
import { isCommandError } from "../lib/session";
import { onVaultsChanged, type VaultLists, type VaultRef, vaultSync, vaultsList, vaultsRefresh } from "../lib/vaults";

// M1 debug card: cached lists + manual refresh/sync until the vault UI
// replaces it.
const lists = ref<VaultLists | null>(null);
const error = ref<string | null>(null);
let unlisten: (() => void) | null = null;

const act = async (fn: () => Promise<unknown>) => {
  error.value = null;
  try {
    await fn();
    lists.value = await vaultsList();
  } catch (e) {
    error.value = isCommandError(e) ? `${e.code}${e.status ? ` (HTTP ${e.status})` : ""}` : String(e);
  }
};

const synced = (at: number | null) => (at ? new Date(at * 1000).toLocaleTimeString() : "never");
const sync = (r: VaultRef) => act(() => vaultSync({ kind: r.kind, id: r.id }));

onMounted(async () => {
  unlisten = await onVaultsChanged(() => void act(async () => {}));
  await act(async () => {});
});
onBeforeUnmount(() => unlisten?.());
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
