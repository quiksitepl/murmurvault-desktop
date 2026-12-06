<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from "vue";
import { type Entry, vaultEntry, vaultEntryCopy, vaultEntryReveal } from "../lib/entries";
import { errorMessage } from "../lib/errors";
import { t } from "../lib/i18n";
import { typeOf } from "../lib/secretTypes";
import { type Item, sameVault } from "../lib/unlock";
import type { VaultRef } from "../lib/vaults";
import Button from "../ui/Button.vue";
import Icon from "../ui/Icon.vue";

const props = defineProps<{ vault: VaultRef; item: Item; vaultName: string; updated: string | null }>();

const entry = ref<Entry | null>(null);
/** Revealed secret values, by field. Dropped with the entry (and on lock: this component goes). */
const revealed = ref<Record<string, string>>({});
const notice = ref<string | null>(null);
const error = ref<string | null>(null);
let noticeTimer: ReturnType<typeof setTimeout> | undefined;

/** The web's field labels (secretTypes.ts). */
const label = (key: string) => {
  switch (key) {
    case "value":
      return t("Key");
    case "username":
      return t("Username");
    case "password":
      return t("Password");
    case "url":
      return t("URL");
    case "notes":
      return t("Notes");
    case "codes":
      return t("Codes (one per line)");
    case "body":
      return t("Note");
    default:
      return key;
  }
};

const multiline = (key: string) => ["value", "notes", "codes", "body"].includes(key);

const load = async () => {
  const ask = { vault: props.vault, id: props.item.id };
  entry.value = null;
  revealed.value = {};
  error.value = null;
  notice.value = null;
  try {
    const answer = await vaultEntry(ask.vault, ask.id);
    if (ask.id === props.item.id && sameVault(ask.vault, props.vault)) entry.value = answer;
  } catch (e) {
    error.value = errorMessage(e);
  }
};
watch(() => [props.vault.kind, props.vault.id, props.item.id], load, { immediate: true });

const toggle = async (key: string) => {
  error.value = null;
  if (key in revealed.value) {
    const { [key]: _, ...rest } = revealed.value;
    revealed.value = rest;
    return;
  }
  const ask = { vault: props.vault, id: props.item.id };
  try {
    const value = await vaultEntryReveal(ask.vault, ask.id, key);
    if (ask.id === props.item.id && sameVault(ask.vault, props.vault))
      revealed.value = { ...revealed.value, [key]: value };
  } catch (e) {
    error.value = errorMessage(e);
  }
};

const copy = async (key: string) => {
  error.value = null;
  clearTimeout(noticeTimer);
  try {
    const { clearAfterSecs } = await vaultEntryCopy(props.vault, props.item.id, key);
    notice.value =
      clearAfterSecs > 0 ? t("Copied. The clipboard clears in :count s.", { count: clearAfterSecs }) : t("Copied.");
    noticeTimer = setTimeout(() => (notice.value = null), 4000);
  } catch (e) {
    notice.value = null;
    error.value = errorMessage(e);
  }
};

onBeforeUnmount(() => {
  clearTimeout(noticeTimer);
  revealed.value = {};
});
</script>

<template>
  <div>
    <div class="flex items-center gap-3">
      <Icon :name="typeOf(item.type).icon" :size="20" class="text-muted-foreground" />
      <h2 class="min-w-0 flex-1 truncate text-lg font-semibold selectable">{{ item.name }}</h2>
      <span v-if="item.tier === 'top'" class="rounded bg-info-surface px-1.5 text-xs text-info">top</span>
    </div>

    <dl class="mt-6 space-y-4" data-test="fields">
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
            class="min-w-0 flex-1 break-words selectable"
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

    <p v-if="item.tier === 'top'" class="mt-6 text-muted-foreground" data-test="top-note">
      {{ t("Top secrets are revealed on the web for now.") }}
    </p>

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
