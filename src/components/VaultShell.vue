<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { errorMessage } from "../lib/errors";
import { locale, t } from "../lib/i18n";
import { typeOf } from "../lib/secretTypes";
import { openWeb, type SessionStatus, signOut } from "../lib/session";
import { createToucher } from "../lib/shell";
import { useInAppShortcuts } from "../lib/shortcuts";
import { sameVault } from "../lib/unlock";
import { useVaultShell } from "../lib/vaultShell";
import type { VaultRef } from "../lib/vaults";
import Button from "../ui/Button.vue";
import Icon from "../ui/Icon.vue";
import TextInput from "../ui/TextInput.vue";
import AppSidebar from "./AppSidebar.vue";
import DeleteEntryDialog from "./DeleteEntryDialog.vue";
import EntryDetail from "./EntryDetail.vue";
import EntryEditor from "./EntryEditor.vue";
import RecallNudge from "./RecallNudge.vue";
import SettingsView from "./SettingsView.vue";
import UpdateActions from "./UpdateActions.vue";
import type { Item } from "../lib/unlock";

const props = defineProps<{ status: SessionStatus; probe: boolean }>();
const emit = defineEmits<{ probe: [] }>();

const shell = useVaultShell();
const {
  lists,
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
  quick,
  quickBusy,
  quickAvailable,
  quickOffered,
} = shell;
const passphrase = ref("");
const pageError = ref<string | null>(null);
const touch = createToucher();

const isOpen = computed(() => selected.value !== null && shell.isUnlocked(selected.value));
const pending = computed(() => current.value?.team?.status === "pending");
const rows = computed(() =>
  query.value.trim()
    ? hits.value.map((h) => ({ vault: h.vault, item: h.item, where: shell.vaultName(h.vault) }))
    : itemsOf.value
      ? items.value.map((item) => ({ vault: itemsOf.value!, item, where: null as string | null }))
      : [],
);
const error = computed(() => pageError.value ?? shell.error.value);

// A new vault, a new form: never carry a typed passphrase across.
watch(selected, () => {
  passphrase.value = "";
  pageError.value = null;
});

const submitUnlock = async () => {
  const secret = passphrase.value;
  passphrase.value = "";
  if (secret) await shell.unlock(secret);
};

/** "Touch ID" / "Windows Hello": product names, not translated. */
const quickMethod = computed(() => (quick.value?.method === "windowsHello" ? "Windows Hello" : "Touch ID"));
/** Quick unlock is on for the selected vault on this computer. */
const quickOnHere = computed(() => selected.value !== null && shell.quickOn(selected.value));
const vaultName = computed(() => current.value?.name ?? "");
// The OS prompt's text (macOS shows "MurmurVault is trying to …").
const unlockQuick = () => shell.unlockQuick(t("unlock the vault “:name”", { name: vaultName.value }));
const enableQuick = () => shell.enableQuick(t("turn on :method for the vault “:name”", { method: quickMethod.value, name: vaultName.value }));

const guard = async (fn: () => Promise<unknown>) => {
  pageError.value = null;
  try {
    await fn();
  } catch (e) {
    pageError.value = errorMessage(e);
  }
};

const openVaultOnWeb = () => {
  const v = current.value;
  if (!v) return guard(() => openWeb({ page: "home" }));
  return guard(() => openWeb(v.kind === "team" ? { page: "teamVault", id: v.id } : { page: "vault", id: v.id }));
};

const dateFormat = computed(() => new Intl.DateTimeFormat(locale.value, { dateStyle: "medium", timeStyle: "short" }));
const formatDate = (iso: string | null) => {
  if (!iso) return null;
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? null : dateFormat.value.format(d);
};

const isShown = (vault: VaultRef, id: number) =>
  shownItem.value !== null && shownItem.value.item.id === id && sameVault(shownItem.value.vault, vault);

// In-app shortcuts (plan Q9): find and lock here, the rest on the shown entry.
const detail = ref<InstanceType<typeof EntryDetail> | null>(null);
const search = ref<HTMLElement | null>(null);
useInAppShortcuts((action) => {
  if (action === "find") {
    const input = search.value?.querySelector("input");
    if (!input) return false;
    input.focus();
    input.select();
    return true;
  }
  if (action === "lock") {
    if (!isOpen.value) return false;
    void shell.lock();
    return true;
  }
  return detail.value?.run(action) ?? false;
});

// Writes (plan Q23): what the vault lets this person do. Always everything
// in a Private vault; the server's `team.can` in a team one (it checks again).
const summaryOf = (r: VaultRef) => shell.allVaults.value.find((v) => sameVault(v, r)) ?? null;
const may = (r: VaultRef, what: "create" | "edit" | "delete") => {
  const v = summaryOf(r);
  if (!v) return false;
  return v.kind === "private" || !!v.team?.can?.[what];
};
const canCreate = computed(() => isOpen.value && selected.value !== null && may(selected.value, "create"));

/** The editor in the detail column: a new entry, or an edit of one. */
const editor = ref<{ vault: VaultRef; item: Item | null } | null>(null);
const editorView = ref<InstanceType<typeof EntryEditor> | null>(null);
/** The entry whose delete is being confirmed. */
const deleting = ref<{ vault: VaultRef; item: Item } | null>(null);
const notice = ref<string | null>(null);

/** Run `next` once the open editor (if any) is left: it asks first when something was typed. */
const leaveEditor = (next: () => void) => {
  if (!editor.value || !editorView.value) {
    editor.value = null;
    return next();
  }
  editorView.value.confirmLeave(() => {
    editor.value = null;
    next();
  });
};
/** The vaults (list and entry) or Settings, in the two columns right of the sidebar. */
const page = ref<"vaults" | "settings">("vaults");
// Both pages show the shell's error: one from the other page (a wrong
// passphrase) doesn't belong here.
watch(page, () => {
  shell.error.value = null;
});
const selectVault = (r: VaultRef) =>
  leaveEditor(() => {
    page.value = "vaults";
    shell.select(r);
  });
const openSettings = () => leaveEditor(() => (page.value = "settings"));
const openRow = (vault: VaultRef, id: number) => leaveEditor(() => shell.openItem(vault, id));
const newEntry = () => {
  const r = selected.value;
  if (!r || !canCreate.value) return;
  leaveEditor(() => {
    notice.value = null;
    editor.value = { vault: { kind: r.kind, id: r.id }, item: null };
  });
};
const editEntry = () => {
  const shown = shownItem.value;
  if (!shown || !may(shown.vault, "edit")) return;
  notice.value = null;
  editor.value = { vault: shown.vault, item: shown.item };
};
const onSaved = (id: number, synced: boolean) => {
  const vault = editor.value?.vault;
  editor.value = null;
  if (!vault) return;
  shell.openItem(vault, id);
  // Not synced since (offline meanwhile): it shows once the next sync lands.
  // Synced: the list re-reads on the sync's event and shows it.
  if (!synced && !shownItem.value) notice.value = t("Saved. It shows here once the vault has synced.");
};
/** Grows when a delete may have proved the passphrase: the 30-day question then asks Rust again. */
const recallAsked = ref(0);
const onDeleted = () => {
  deleting.value = null;
  recallAsked.value++;
  shell.clearItem();
};
// A vault that locks takes its editor and delete question with it: the
// typed values go, and nothing is saved or deleted under a later unlock.
watch(
  () => shell.unlocked.value,
  () => {
    if (editor.value && !shell.isUnlocked(editor.value.vault)) editor.value = null;
    if (deleting.value && !shell.isUnlocked(deleting.value.vault)) deleting.value = null;
  },
);
watch(shownItem, (s) => {
  if (s) notice.value = null;
});

// Any input in the window while a vault is open keeps it unlocked.
const onActivity = () => touch(isOpen.value ? selected.value : null);
</script>

<template>
  <div
    class="grid h-full grid-cols-[15rem_20rem_1fr] overflow-hidden"
    @pointerdown.capture="onActivity"
    @keydown.capture="onActivity"
  >
    <AppSidebar
      :lists="lists"
      :selected="selected"
      :unlocked="unlocked"
      :me="status.me"
      :probe="probe"
      :settings-open="page === 'settings'"
      @select="selectVault"
      @settings="openSettings"
      @lock-all="shell.lockAll"
      @sign-out="guard(signOut)"
      @manage-on-web="guard(() => openWeb({ page: 'home' }))"
      @create-vault="guard(() => openWeb({ page: 'vaultsCreate' }))"
      @probe="emit('probe')"
    />

    <template v-if="page === 'vaults'">
    <!-- List column -->
    <section class="flex min-h-0 flex-col border-r border-border">
      <div
        v-if="props.status.frozenUntil !== null"
        class="m-3 mb-0 rounded-md bg-warning-surface p-3 text-xs text-warning"
        data-test="frozen"
      >
        {{ t("This account is scheduled for deletion. Cancel the deletion on the web to use it again.") }}
        <button type="button" class="ml-1 underline" @click="guard(() => openWeb({ page: 'accountDeletion' }))">
          {{ t("On the web") }}
        </button>
      </div>
      <div
        v-if="props.status.upgradeRequired"
        class="m-3 mb-0 space-y-2 rounded-md bg-warning-surface p-3 text-xs text-warning"
        data-test="upgrade-required"
      >
        <p>{{ t("This version of the app is no longer supported. Update the app.") }}</p>
        <UpdateActions />
      </div>

      <header v-if="current" class="flex items-center gap-2 px-4 pt-4 pb-2">
        <div class="min-w-0 flex-1">
          <h1 class="truncate text-base font-semibold" data-test="vault-title">{{ current.name }}</h1>
          <p v-if="current.team" class="truncate text-xs text-muted-foreground">
            {{ t("Team vault") }} · {{ current.team.ownerName }}
          </p>
        </div>
        <Button
          v-if="canCreate"
          variant="ghost"
          size="icon"
          data-test="new-entry"
          :title="t('New secret')"
          :aria-label="t('New secret')"
          @click="newEntry"
        >
          <Icon name="plus" />
        </Button>
        <Button
          v-if="!pending"
          variant="ghost"
          size="icon"
          :title="t('Sync')"
          :aria-label="t('Sync')"
          :disabled="syncing"
          @click="shell.sync"
        >
          <Icon name="refresh" :class="syncing ? 'animate-spin' : ''" />
        </Button>
        <Button
          v-if="isOpen"
          variant="ghost"
          size="icon"
          data-test="lock"
          :title="t('Lock')"
          :aria-label="t('Lock')"
          @click="shell.lock"
        >
          <Icon name="lock" />
        </Button>
      </header>

      <!-- No vault at all -->
      <div v-if="lists && !current" class="m-auto max-w-56 space-y-3 p-4 text-center" data-test="no-vaults">
        <p class="text-muted-foreground">
          {{
            t(
              "Vaults are created on the web, where you choose a passphrase and link passkeys. Come back here when it is ready.",
            )
          }}
        </p>
        <Button @click="guard(() => openWeb({ page: 'vaultsCreate' }))">
          <Icon name="external" />
          {{ t("Create a vault on the web") }}
        </Button>
      </div>

      <!-- Invitation not accepted yet -->
      <div v-else-if="pending" class="space-y-3 p-4" data-test="pending">
        <p class="text-muted-foreground">
          {{
            t(
              ":owner still has to confirm your access. Entries appear here once they do; until then there is nothing to unlock.",
              { owner: current?.team?.ownerName ?? "" },
            )
          }}
        </p>
        <Button variant="outline" size="sm" @click="openVaultOnWeb">
          <Icon name="external" />
          {{ t("On the web") }}
        </Button>
      </div>

      <!-- Locked -->
      <div v-else-if="current && !isOpen" class="space-y-3 p-4" data-test="unlock">
        <Button
          v-if="quickOnHere && quickAvailable"
          class="w-full"
          data-test="unlock-quick"
          :disabled="unlocking"
          @click="unlockQuick"
        >
          <Icon name="fingerprint" />
          {{ t("Unlock with :method", { method: quickMethod }) }}
        </Button>
        <Button
          v-if="current.passkeys > 0"
          variant="outline"
          class="w-full"
          data-test="unlock-passkey"
          :disabled="unlocking"
          @click="shell.unlockPasskey"
        >
          <Icon name="key" />
          {{ t("Unlock with a passkey") }}
        </Button>
        <form class="space-y-3" data-test="unlock-form" @submit.prevent="submitUnlock">
          <p class="text-muted-foreground">{{ t("Enter the vault passphrase to unlock it.") }}</p>
          <TextInput
            v-model="passphrase"
            type="password"
            data-test="unlock-passphrase"
            :placeholder="t('Vault passphrase')"
            :autofocus="!(quickOnHere && quickAvailable)"
          />
          <Button
            type="submit"
            class="w-full"
            :variant="quickOnHere && quickAvailable ? 'outline' : undefined"
            data-test="unlock-submit"
            :disabled="unlocking || !passphrase"
          >
            <Icon name="lock-open" />
            {{ unlocking ? t("Unlocking…") : t("Unlock") }}
          </Button>
        </form>
        <button
          v-if="quickOnHere"
          type="button"
          class="text-xs text-muted-foreground underline"
          data-test="quick-off"
          :disabled="quickBusy"
          @click="shell.disableQuick"
        >
          {{ t("Turn off :method for this vault", { method: quickMethod }) }}
        </button>
      </div>

      <!-- Unlocked: search + list -->
      <template v-else-if="isOpen">
        <RecallNudge
          v-if="selected"
          :key="`${selected.kind}:${selected.id}:${shell.unlockCount(selected)}:${recallAsked}`"
          :vault="selected"
        />
        <div ref="search" class="relative px-3 pb-2">
          <Icon name="search" class="pointer-events-none absolute top-2.5 left-6 text-muted-foreground" />
          <TextInput
            :model-value="query"
            type="search"
            class="pl-9"
            data-test="search"
            :placeholder="t('Search unlocked vaults')"
            @update:model-value="shell.setQuery"
          />
        </div>
        <ul class="min-h-0 flex-1 overflow-y-auto px-2 pb-2" data-test="items">
          <li v-for="r in rows" :key="`${r.vault.kind}:${r.vault.id}:${r.item.id}`">
            <button
              type="button"
              data-test="item-row"
              class="flex w-full items-center gap-3 rounded-md px-2 py-2 text-left hover:bg-accent"
              :class="isShown(r.vault, r.item.id) ? 'bg-accent' : ''"
              @click="openRow(r.vault, r.item.id)"
            >
              <Icon :name="typeOf(r.item.type).icon" class="text-muted-foreground" />
              <span class="min-w-0 flex-1">
                <span class="block truncate">{{ r.item.name }}</span>
                <span class="block truncate text-xs text-muted-foreground">
                  {{ typeOf(r.item.type).label() }}<template v-if="r.where"> · {{ r.where }}</template>
                </span>
              </span>
              <span v-if="r.item.tier === 'top'" class="rounded bg-info-surface px-1.5 text-xs text-info">top</span>
            </button>
          </li>
          <li v-if="rows.length === 0" class="p-4 text-center text-muted-foreground" data-test="empty">
            {{ query.trim() ? t("Nothing matches.") : t("This vault is empty.") }}
          </li>
        </ul>
        <div v-if="quickAvailable" class="border-t border-border px-4 py-3 text-xs" data-test="quick-row">
          <template v-if="quickOffered">
            <p>{{ t("Unlock this vault with :method next time?", { method: quickMethod }) }}</p>
            <div class="mt-2 flex gap-2">
              <Button size="sm" data-test="quick-on" :disabled="quickBusy" @click="enableQuick">
                <Icon name="fingerprint" />
                {{ t("Use :method", { method: quickMethod }) }}
              </Button>
              <Button size="sm" variant="ghost" data-test="quick-not-now" @click="shell.dismissOffer">
                {{ t("Not now") }}
              </Button>
            </div>
          </template>
          <p v-else class="flex items-center gap-2 text-muted-foreground">
            <Icon name="fingerprint" />
            <span class="flex-1">
              {{
                quickOnHere
                  ? t(":method unlock is on for this vault on this computer.", { method: quickMethod })
                  : t(":method unlock is off for this vault.", { method: quickMethod })
              }}
            </span>
            <button
              type="button"
              class="underline"
              data-test="quick-toggle"
              :disabled="quickBusy"
              @click="quickOnHere ? shell.disableQuick() : enableQuick()"
            >
              {{ quickOnHere ? t("Turn off") : t("Turn on") }}
            </button>
          </p>
        </div>
        <p v-if="skipped > 0 && !query.trim()" class="px-4 pb-3 text-xs text-warning">
          {{
            t(":count entry could not be read on this computer.|:count entries could not be read on this computer.", {
              count: skipped,
            })
          }}
        </p>
      </template>

      <p v-if="error" class="mx-4 mb-4 text-destructive" role="alert" data-test="error">{{ error }}</p>
    </section>

    <!-- Detail column -->
    <section class="min-w-0 overflow-y-auto p-6" data-test="detail">
      <EntryEditor
        v-if="editor"
        ref="editorView"
        :key="`${editor.vault.kind}:${editor.vault.id}:${shell.unlockCount(editor.vault)}:${editor.item?.id ?? 'new'}:${editor.item?.revision ?? ''}`"
        :vault="editor.vault"
        :item="editor.item"
        @saved="onSaved"
        @close="editor = null"
      />
      <EntryDetail
        v-else-if="shownItem"
        ref="detail"
        :key="`${shownItem.vault.kind}:${shownItem.vault.id}:${shownItem.item.id}:${shownItem.item.revision}:${shell.unlockCount(shownItem.vault)}`"
        :vault="shownItem.vault"
        :item="shownItem.item"
        :vault-name="shell.vaultName(shownItem.vault)"
        :updated="formatDate(shownItem.item.updatedAt)"
        :can-edit="may(shownItem.vault, 'edit')"
        :can-delete="may(shownItem.vault, 'delete')"
        @edit="editEntry"
        @delete="deleting = { vault: shownItem.vault, item: shownItem.item }"
      />
      <p v-else-if="notice" class="mt-24 text-center text-muted-foreground" role="status" data-test="saved-notice">
        {{ notice }}
      </p>
      <p v-else class="mt-24 text-center text-muted-foreground">
        {{ isOpen ? t("Select an entry to see its details.") : "" }}
      </p>
    </section>
    </template>
    <section v-else class="col-span-2 min-w-0 overflow-y-auto p-6" data-test="settings-page">
      <SettingsView :me="status.me" :shell="shell" />
    </section>

    <DeleteEntryDialog
      v-if="deleting"
      :key="`${deleting.vault.kind}:${deleting.vault.id}:${deleting.item.id}:${shell.unlockCount(deleting.vault)}`"
      :vault="deleting.vault"
      :item="deleting.item"
      :team="deleting.vault.kind === 'team'"
      :quick-method="shell.quickOn(deleting.vault) && quickAvailable ? quickMethod : null"
      @deleted="onDeleted"
      @close="deleting = null"
    />
  </div>
</template>
