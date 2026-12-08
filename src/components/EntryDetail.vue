<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from "vue";
import {
  type Entry,
  vaultEntry,
  vaultEntryAutotype,
  vaultEntryCopy,
  vaultEntryOpenUrl,
  vaultEntryReveal,
} from "../lib/entries";
import { errorMessage } from "../lib/errors";
import { isCommandError } from "../lib/session";
import type { Action } from "../lib/shortcuts";
import { t } from "../lib/i18n";
import { typeOf } from "../lib/secretTypes";
import { formatCountdown, onTopRevealChanged, vaultEntryHideTop } from "../lib/top";
import type { Item } from "../lib/unlock";
import type { VaultRef } from "../lib/vaults";
import { fieldLabel, multilineField } from "../lib/writes";
import Button from "../ui/Button.vue";
import Icon from "../ui/Icon.vue";
import TopReveal from "./TopReveal.vue";

const props = defineProps<{
  vault: VaultRef;
  item: Item;
  vaultName: string;
  updated: string | null;
  /** The vault lets this person edit / delete entries (always in a Private vault; `team.can` in a team one). */
  canEdit?: boolean;
  canDelete?: boolean;
}>();
const emit = defineEmits<{ edit: []; delete: [] }>();

const entry = ref<Entry | null>(null);
/** Revealed secret values, by field. Dropped with the entry (and on lock: this component goes). */
const revealed = ref<Record<string, string>>({});
const notice = ref<string | null>(null);
const error = ref<string | null>(null);
let noticeTimer: ReturnType<typeof setTimeout> | undefined;
/**
 * This view shows one entry at one revision (the parent re-creates it when
 * either changes): answers arriving after it went are dropped.
 */
let alive = true;
const changed = (e: unknown) => typeof e === "object" && e !== null && (e as { code?: string }).code === "E_CHANGED";

const label = fieldLabel;
const multiline = multilineField;

/** When a revealed top entry's window closes, on this computer's clock (ms). */
const revealedUntil = ref<number | null>(null);
const now = ref(Date.now());

/** Reads overlap (the countdown's end, an event, a reveal): only the latest one is shown. */
let reads = 0;

/** One reveal per field in flight; Hide cancels it (a late answer can't undo Hide). */
const revealing = new Map<string, number>();
let asks = 0;

/** Shown values go, and so do answers still on their way (a late one can't bring them back). */
const dropRevealed = () => {
  revealed.value = {};
  revealing.clear();
};

/**
 * Rust sealed this top entry (window over, Hide, a lock): its fields go now, not when the next
 * read comes back, and reads already on their way (from before) are dropped.
 */
const sealTop = () => {
  reads++;
  dropRevealed();
  revealedUntil.value = null;
  if (entry.value) entry.value = { ...entry.value, fields: [], unlock: null, revealedFor: null };
};

const load = async () => {
  const mine = ++reads;
  try {
    const answer = await vaultEntry(props.vault, props.item.id, props.item.revision);
    if (!alive || mine !== reads) return;
    entry.value = answer;
    error.value = null;
    dropRevealed();
    revealedUntil.value = answer.revealedFor === null ? null : Date.now() + answer.revealedFor * 1000;
    now.value = Date.now();
  } catch (e) {
    if (!alive || mine !== reads) return;
    // A top entry's values may be gone in Rust (window over, a lock): don't keep showing them.
    if (props.item.tier === "top") sealTop();
    // A newer revision is on its way: the list refresh replaces this view.
    if (!changed(e)) error.value = errorMessage(e);
  }
};
void load();

// A revealed top entry counts down to its window's end, then reads again (sealed).
const tick = setInterval(() => {
  now.value = Date.now();
  if (revealedUntil.value !== null && revealedUntil.value <= now.value) {
    sealTop();
    void load();
  }
}, 1000);
const revealedLeft = computed(() =>
  revealedUntil.value === null ? 0 : Math.ceil((revealedUntil.value - now.value) / 1000),
);
const topSealed = computed(() => props.item.tier === "top" && entry.value?.revealedFor == null);

// Rust dropped this vault's revealed values (window over, or auto-type typed this one).
const unlisten = onTopRevealChanged((vault) => {
  if (alive && vault.kind === props.vault.kind && vault.id === props.vault.id && props.item.tier === "top") {
    sealTop();
    void load();
  }
});

const hideTop = async () => {
  sealTop();
  try {
    await vaultEntryHideTop(props.vault, props.item.id);
  } finally {
    if (alive) await load();
  }
};

const toggle = async (key: string) => {
  error.value = null;
  if (key in revealed.value || revealing.has(key)) {
    revealing.delete(key);
    const { [key]: _, ...rest } = revealed.value;
    revealed.value = rest;
    return;
  }
  // Only from a soft entry's view, under the unlock it was read with.
  const unlock = entry.value?.unlock;
  if (unlock == null) return;
  const mine = ++asks;
  revealing.set(key, mine);
  try {
    const value = await vaultEntryReveal(props.vault, props.item.id, props.item.revision, unlock, key);
    if (alive && revealing.get(key) === mine) revealed.value = { ...revealed.value, [key]: value };
  } catch (e) {
    if (alive && revealing.get(key) === mine && !changed(e)) error.value = errorMessage(e);
  } finally {
    if (revealing.get(key) === mine) revealing.delete(key);
  }
};

/** Copies overlap: only the latest one's outcome is shown (it is what the clipboard holds). */
let copies = 0;

const copy = async (key: string) => {
  const unlock = entry.value?.unlock;
  if (unlock == null) return;
  error.value = null;
  // The last confirmation is about the previous value: never let it stand for this copy.
  notice.value = null;
  clearTimeout(noticeTimer);
  const mine = ++copies;
  try {
    const { clearAfterSecs } = await vaultEntryCopy(
      props.vault,
      props.item.id,
      props.item.revision,
      unlock,
      key,
      () => alive,
    );
    if (!alive || mine !== copies) return;
    notice.value =
      clearAfterSecs > 0
        ? t("Copied. MurmurVault will try to clear it from the clipboard in :count s unless you copy something else.", {
            count: clearAfterSecs,
          })
        : t("Copied.");
    noticeTimer = setTimeout(() => (notice.value = null), 4000);
  } catch (e) {
    if (!alive || mine !== copies) return;
    notice.value = null;
    // Said app-wide (the clipboard-cleared event), even once this view is gone.
    if (isCommandError(e) && e.code === "E_CLIPBOARD_CLEARED") return;
    error.value = changed(e) ? t("This entry changed. Try again.") : errorMessage(e);
  }
};

/** A field this entry has with a value. */
const has = (key: string) => entry.value?.fields.some((f) => f.key === key && !f.empty) ?? false;

/** Calls on this entry under the unlock it was read with; errors show here. */
const act = async (fn: (unlock: number) => Promise<unknown>) => {
  const unlock = entry.value?.unlock;
  if (unlock == null) return;
  error.value = null;
  try {
    await fn(unlock);
  } catch (e) {
    if (alive) error.value = changed(e) ? t("This entry changed. Try again.") : errorMessage(e);
  }
};

/**
 * An in-app shortcut (plan Q9) on this entry: whether it applied. Top entries only say why not;
 * a field the entry lacks leaves the key alone.
 */
const run = (action: Action): boolean => {
  const actions = ["copyUsername", "copyPassword", "typeSelected", "openUrl", "copyUrl"];
  if (!actions.includes(action) || !entry.value) return false;
  if (topSealed.value) {
    error.value = t("Reveal this top secret first.");
    return true;
  }
  const secret = entry.value.fields.find((f) => f.secret)?.key;
  switch (action) {
    case "copyUsername":
      if (!has("username")) return false;
      void copy("username");
      return true;
    case "copyPassword":
      if (!secret || !has(secret)) return false;
      void copy(secret);
      return true;
    case "copyUrl":
      if (!has("url")) return false;
      void copy("url");
      return true;
    case "openUrl":
      if (!has("url")) return false;
      void act((unlock) => vaultEntryOpenUrl(props.vault, props.item.id, props.item.revision, unlock));
      return true;
    case "typeSelected":
      void act((unlock) => vaultEntryAutotype(props.vault, props.item.id, props.item.revision, unlock));
      return true;
  }
  return false;
};

defineExpose({ run });

onBeforeUnmount(() => {
  alive = false;
  clearTimeout(noticeTimer);
  clearInterval(tick);
  void unlisten.then((stop) => stop());
  revealed.value = {};
});
</script>

<template>
  <div>
    <div class="flex items-center gap-3">
      <Icon :name="typeOf(item.type).icon" :size="20" class="text-muted-foreground" />
      <h2 class="min-w-0 flex-1 truncate text-lg font-semibold selectable">{{ item.name }}</h2>
      <span v-if="item.tier === 'top'" class="rounded bg-info-surface px-1.5 text-xs text-info">top</span>
      <Button
        v-if="canEdit"
        variant="ghost"
        size="icon"
        data-test="edit"
        :title="t('Edit secret')"
        :aria-label="t('Edit secret')"
        @click="emit('edit')"
      >
        <Icon name="pencil" />
      </Button>
      <Button
        v-if="canDelete"
        variant="ghost"
        size="icon"
        data-test="delete"
        :title="t('Delete secret')"
        :aria-label="t('Delete secret')"
        @click="emit('delete')"
      >
        <Icon name="trash" />
      </Button>
    </div>

    <!-- Values aren't selectable and native copy is refused here: a copy
         goes through Rust (sensitive markers, auto-clear), never the
         webview's plain clipboard write. -->
    <dl class="mt-6 space-y-4" data-test="fields" @copy.prevent @cut.prevent>
      <div v-for="f in entry?.fields ?? []" :key="f.key" :data-test="`field-${f.key}`">
        <dt class="text-xs font-medium tracking-label text-muted-foreground uppercase">{{ label(f.key) }}</dt>
        <dd class="mt-1 flex items-start gap-2">
          <span v-if="f.empty" class="flex-1 text-muted-foreground">—</span>
          <span
            v-else-if="f.secret && !(f.key in revealed)"
            class="flex-1 font-mono tracking-widest text-muted-foreground"
            data-test="masked"
            >••••••••••</span
          >
          <span
            v-else
            class="min-w-0 flex-1 break-words"
            :class="[f.secret ? 'font-mono' : '', multiline(f.key) ? 'whitespace-pre-wrap' : '']"
            data-test="value"
            >{{ f.secret ? revealed[f.key] : f.value }}</span
          >
          <template v-if="!f.empty">
            <Button v-if="f.secret" variant="ghost" size="sm" :data-test="`reveal-${f.key}`" @click="toggle(f.key)">
              {{ f.key in revealed ? t("Hide") : t("Show") }}
            </Button>
            <Button variant="outline" size="sm" :data-test="`copy-${f.key}`" @click="copy(f.key)">
              {{ t("Copy") }}
            </Button>
          </template>
        </dd>
      </div>
    </dl>

    <template v-if="item.tier === 'top' && entry">
      <div
        v-if="entry.revealedFor !== null"
        class="mt-4 flex items-center gap-2 text-sm text-muted-foreground"
        role="status"
        data-test="top-revealed"
      >
        <span class="flex-1">{{
          t("Shown until the reveal window closes in :time.", { time: formatCountdown(revealedLeft) })
        }}</span>
        <Button variant="ghost" size="sm" data-test="top-hide" @click="hideTop">{{ t("Hide") }}</Button>
      </div>
      <TopReveal v-else :vault="vault" :item="item" @revealed="load" />
    </template>

    <dl class="mt-8 grid grid-cols-[8rem_1fr] gap-x-4 gap-y-2 border-t border-border pt-4 text-xs">
      <dt class="text-muted-foreground">{{ t("Type") }}</dt>
      <dd>{{ typeOf(item.type).label() }}</dd>
      <dt class="text-muted-foreground">{{ t("Vault") }}</dt>
      <dd>{{ vaultName }}</dd>
      <template v-if="updated">
        <dt class="text-muted-foreground">{{ t("Updated") }}</dt>
        <dd>{{ updated }}</dd>
      </template>
    </dl>

    <p v-if="notice" class="mt-4 text-success" role="status" data-test="notice">{{ notice }}</p>
    <p v-if="error" class="mt-4 text-destructive" role="alert" data-test="entry-error">{{ error }}</p>
  </div>
</template>
