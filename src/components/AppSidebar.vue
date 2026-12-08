<script setup lang="ts">
import { computed, ref } from "vue";
import { t } from "../lib/i18n";
import type { Me } from "../lib/session";
import { sameVault } from "../lib/unlock";
import type { VaultLists, VaultRef, VaultSummary } from "../lib/vaults";
import Button from "../ui/Button.vue";
import Icon from "../ui/Icon.vue";
import ShortcutsDialog from "./ShortcutsDialog.vue";

const props = defineProps<{
  lists: VaultLists | null;
  selected: VaultRef | null;
  unlocked: VaultRef[];
  me: Me | null;
  probe: boolean;
  /** Settings is shown (no vault row is the current page then). */
  settingsOpen?: boolean;
}>();
const emit = defineEmits<{
  select: [vault: VaultRef];
  lockAll: [];
  signOut: [];
  manageOnWeb: [];
  createVault: [];
  settings: [];
  probe: [];
}>();

const showShortcuts = ref(false);

const isUnlocked = (v: VaultRef) => props.unlocked.some((u) => sameVault(u, v));
const isSelected = (v: VaultRef) => !props.settingsOpen && props.selected !== null && sameVault(props.selected, v);
const teamVaults = computed(() => (props.lists?.teamAvailable ? props.lists.teamVaults : []));
const groups = computed(() => [
  { key: "private", label: t("Private vaults"), vaults: props.lists?.vaults ?? [] },
  { key: "team", label: t("Team vaults"), vaults: teamVaults.value },
]);
const subtitle = (v: VaultSummary) => (v.team ? (v.team.status === "pending" ? t("Waiting") : v.team.ownerName) : null);
</script>

<template>
  <aside class="flex h-full flex-col border-r border-sidebar-border bg-sidebar text-sidebar-foreground">
    <div class="flex items-center gap-2 px-4 pt-4 pb-3 font-semibold tracking-tight">
      <Icon name="shield" :size="18" />
      <span>murmurvault</span>
    </div>

    <nav class="flex-1 space-y-4 overflow-y-auto px-2 pb-2">
      <section v-for="g in groups" v-show="g.key === 'private' || g.vaults.length > 0" :key="g.key">
        <h2 class="px-2 pb-1 text-xs font-medium tracking-label text-muted-foreground uppercase">
          {{ g.label }}
        </h2>
        <ul>
          <li v-for="v in g.vaults" :key="`${v.kind}:${v.id}`">
            <button
              type="button"
              :data-test="`sidebar-vault-${v.kind}-${v.id}`"
              :aria-current="isSelected(v) ? 'page' : undefined"
              class="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left hover:bg-sidebar-accent"
              :class="isSelected(v) ? 'bg-sidebar-accent font-medium' : ''"
              @click="emit('select', v)"
            >
              <Icon
                :name="isUnlocked(v) ? 'lock-open' : 'lock'"
                :class="isUnlocked(v) ? 'text-success' : 'text-muted-foreground'"
              />
              <span class="sr-only">{{ isUnlocked(v) ? t("Unlocked") : t("Locked") }}</span>
              <span class="min-w-0 flex-1">
                <span class="block truncate">{{ v.name }}</span>
                <span v-if="subtitle(v)" class="block truncate text-xs text-muted-foreground">{{ subtitle(v) }}</span>
              </span>
              <span class="text-xs text-muted-foreground tabular-nums">{{ v.secretsTotal }}</span>
            </button>
          </li>
        </ul>
        <button
          v-if="g.key === 'private' && g.vaults.length === 0 && lists"
          type="button"
          class="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-muted-foreground hover:bg-sidebar-accent"
          @click="emit('createVault')"
        >
          <Icon name="plus" />
          {{ t("Create your first vault") }}
        </button>
      </section>
    </nav>

    <div class="space-y-1 border-t border-sidebar-border p-2">
      <Button
        variant="ghost"
        size="sm"
        class="w-full justify-start"
        data-test="lock-all"
        :disabled="unlocked.length === 0"
        @click="emit('lockAll')"
      >
        <Icon name="lock" />
        {{ t("Lock all vaults") }}
      </Button>
      <Button
        variant="ghost"
        size="sm"
        class="w-full justify-start"
        data-test="open-shortcuts"
        @click="showShortcuts = true"
      >
        <Icon name="keyboard" />
        {{ t("Keyboard shortcuts") }}
      </Button>
      <Button
        variant="ghost"
        size="sm"
        class="w-full justify-start"
        data-test="open-settings"
        :aria-current="settingsOpen ? 'page' : undefined"
        :class="settingsOpen ? 'bg-sidebar-accent font-medium' : ''"
        @click="emit('settings')"
      >
        <Icon name="settings" />
        {{ t("Settings") }}
      </Button>
      <Button variant="ghost" size="sm" class="w-full justify-start" @click="emit('manageOnWeb')">
        <Icon name="external" />
        {{ t("On the web") }}
      </Button>
      <Button v-if="probe" variant="ghost" size="sm" class="w-full justify-start" @click="emit('probe')">
        <Icon name="alert" />
        Probe
      </Button>
      <div class="flex items-center gap-2 px-2 pt-2">
        <div class="min-w-0 flex-1">
          <div class="truncate text-sm font-medium">{{ me?.name }}</div>
          <div class="truncate text-xs text-muted-foreground">{{ me?.email }}</div>
        </div>
        <Button
          variant="ghost"
          size="icon"
          data-test="sign-out"
          :title="t('Log out')"
          :aria-label="t('Log out')"
          @click="emit('signOut')"
        >
          <Icon name="log-out" />
        </Button>
      </div>
    </div>
    <ShortcutsDialog v-if="showShortcuts" @close="showShortcuts = false" />
  </aside>
</template>
