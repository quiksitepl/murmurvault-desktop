<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from "vue";
import { t } from "../lib/i18n";
import { SECRET_TYPES, typeOf } from "../lib/secretTypes";
import { useLockWarning } from "../lib/shell";
import { passkeyMessage, vaultTopStatus } from "../lib/top";
import type { Item } from "../lib/unlock";
import type { VaultRef } from "../lib/vaults";
import {
  type FormField,
  fieldLabel,
  multilineField,
  TYPE_FIELDS,
  vaultEntryCreate,
  vaultEntryEditForm,
  vaultEntryNewUid,
  vaultEntryUpdate,
  writeErrorMessage,
} from "../lib/writes";
import Button from "../ui/Button.vue";
import Icon from "../ui/Icon.vue";
import TextInput from "../ui/TextInput.vue";

/**
 * Create an entry (a top one where the vault offers it: a passkey seals its value), or edit one
 * (a top entry: rename only). Rust seals and sends; the values
 * typed here (and, for an edit, the entry's current values) are the only plaintext this window
 * holds (plan Q10). They are dropped when the editor goes, which a lock of its vault forces: an
 * idle lock is warned about first when something was typed; every other lock comes at once.
 */
const props = defineProps<{ vault: VaultRef; item?: Item | null }>();
const emit = defineEmits<{ saved: [id: number, synced: boolean]; close: [] }>();

const editing = computed(() => !!props.item);
const loading = ref(true);
/** The form could be filled (an edit read its entry; a create got its uid). */
const ready = ref(false);
const tier = ref<"soft" | "top">("soft");
/** A new entry's protection: top only where `vault_top_status` offers it. */
const protection = ref<"soft" | "top">("soft");
const topOffered = ref(false);
const type = ref("login");
const name = ref("");
const fields = ref<FormField[]>(TYPE_FIELDS.login!.map((f) => ({ ...f, value: "" })));
/** Secret fields the person chose to show while typing. */
const shown = ref<Record<string, boolean>>({});
const saving = ref(false);
const error = ref<string | null>(null);
const nameError = ref<string | null>(null);
/** The leave question is open; what to run once the person discards. */
const leaving = ref<(() => void) | null>(null);
let unlock: number | null = null;
let revision = "";
let uid: string | null = null;
let initial = "";
let alive = true;

const snapshot = () =>
  JSON.stringify([type.value, protection.value, name.value, fields.value.map((f) => f.value)]);
const dirty = () => ready.value && snapshot() !== initial;

// The parent re-creates the editor for another vault.
const { warned, stay } = useLockWarning(props.vault, dirty);

const load = async () => {
  try {
    if (props.item) {
      const form = await vaultEntryEditForm(props.vault, props.item.id, props.item.revision);
      if (!alive) return;
      tier.value = form.tier;
      type.value = form.type;
      name.value = form.name;
      fields.value = form.fields;
      unlock = form.unlock;
      revision = form.revision;
    } else {
      uid = await vaultEntryNewUid();
      // Offered or not, a create works: a failed status only leaves top out.
      topOffered.value = await vaultTopStatus(props.vault)
        .then((s) => s?.canCreate === true)
        .catch(() => false);
    }
    if (alive) ready.value = true;
  } catch (e) {
    if (alive) error.value = writeErrorMessage(e);
  } finally {
    if (alive) {
      loading.value = false;
      initial = snapshot();
    }
  }
};
void load();

/** A new entry's type: the fields follow it, keeping what was typed into fields both types have. */
const setType = (next: string) => {
  const typed = Object.fromEntries(fields.value.map((f) => [f.key, f.value]));
  type.value = next;
  fields.value = (TYPE_FIELDS[next] ?? []).map((f) => ({ ...f, value: typed[f.key] ?? "" }));
};

const save = async () => {
  if (saving.value || !ready.value) return;
  error.value = null;
  nameError.value = null;
  if (!name.value.trim()) {
    nameError.value = t("Give the secret a name.");
    return;
  }
  const draft = {
    name: name.value,
    fields: tier.value === "top" ? {} : Object.fromEntries(fields.value.map((f) => [f.key, f.value])),
  };
  saving.value = true;
  try {
    let saved;
    if (props.item) {
      if (unlock === null) return;
      saved = await vaultEntryUpdate(props.vault, props.item.id, revision, unlock, draft);
    } else {
      if (uid === null) return;
      saved = await vaultEntryCreate(props.vault, uid, type.value, draft, protection.value === "top");
    }
    if (alive) emit("saved", saved.id, saved.synced);
  } catch (e) {
    if (alive) error.value = passkeyMessage(e) ?? writeErrorMessage(e);
  } finally {
    if (alive) saving.value = false;
  }
};

/** Leave the editor (Cancel, another entry or vault): asks first when something was typed. */
const confirmLeave = (next: () => void) => {
  if (saving.value) return;
  if (!dirty()) return next();
  leaving.value = next;
};
const cancel = () => confirmLeave(() => emit("close"));
const discard = () => {
  const next = leaving.value;
  leaving.value = null;
  next?.();
};

const onKeydown = (e: KeyboardEvent) => {
  if (e.key !== "Escape") return;
  e.preventDefault();
  if (leaving.value) leaving.value = null;
  else cancel();
};

defineExpose({ confirmLeave });

onBeforeUnmount(() => {
  alive = false;
  // Drop every value this view held.
  name.value = "";
  fields.value = [];
  shown.value = {};
  initial = "";
});
</script>

<template>
  <form class="space-y-5" data-test="editor" @submit.prevent="save" @keydown="onKeydown">
    <div v-if="warned" class="sticky top-0 z-10 rounded-md bg-background" role="alert" data-test="lock-warning">
      <div class="flex items-center gap-3 rounded-md bg-warning-surface p-3 text-warning">
        <Icon name="lock" />
        <div class="min-w-0 flex-1">
          <p class="font-medium">{{ t("Locking soon") }}</p>
          <p class="text-xs">{{ t("What you typed here is not saved, and is lost when the vault locks.") }}</p>
        </div>
        <Button size="sm" variant="outline" data-test="stay-unlocked" @click="stay">{{ t("Stay unlocked") }}</Button>
      </div>
    </div>
    <div class="flex items-center gap-3">
      <Icon :name="typeOf(type).icon" :size="20" class="text-muted-foreground" />
      <h2 class="min-w-0 flex-1 truncate text-lg font-semibold">
        {{ editing ? t("Edit secret") : t("New secret") }}
      </h2>
    </div>

    <p v-if="loading" class="text-muted-foreground">…</p>
    <template v-else-if="ready">
      <div v-if="!editing" class="space-y-1.5">
        <span class="text-xs font-medium tracking-label text-muted-foreground uppercase">{{ t("Type") }}</span>
        <div class="flex flex-wrap gap-2" role="radiogroup" :aria-label="t('Type')">
          <Button
            v-for="(def, key) in SECRET_TYPES"
            :key="key"
            size="sm"
            role="radio"
            :aria-checked="type === key"
            :variant="type === key ? 'default' : 'outline'"
            :data-test="`type-${key}`"
            @click="setType(key)"
          >
            <Icon :name="def.icon" />
            {{ def.label() }}
          </Button>
        </div>
      </div>

      <div v-if="!editing && topOffered" class="space-y-1.5">
        <span class="text-xs font-medium tracking-label text-muted-foreground uppercase">{{ t("Protection") }}</span>
        <div class="flex flex-wrap gap-2" role="radiogroup" :aria-label="t('Protection')">
          <Button
            size="sm"
            role="radio"
            :aria-checked="protection === 'soft'"
            :variant="protection === 'soft' ? 'default' : 'outline'"
            data-test="protection-soft"
            @click="protection = 'soft'"
          >
            {{ t("Regular") }}
          </Button>
          <Button
            size="sm"
            role="radio"
            :aria-checked="protection === 'top'"
            :variant="protection === 'top' ? 'default' : 'outline'"
            data-test="protection-top"
            @click="protection = 'top'"
          >
            <Icon name="shield" />
            {{ t("Top secret") }}
          </Button>
        </div>
        <p class="text-xs text-muted-foreground" data-test="protection-note">
          {{
            protection === "top"
              ? t("Reading it needs an emailed code and a passkey tap. Saving it asks for a passkey tap now.")
              : t("Opens with the vault.")
          }}
        </p>
      </div>

      <label class="block space-y-1.5">
        <span class="text-xs font-medium tracking-label text-muted-foreground uppercase">{{ t("Name") }}</span>
        <TextInput
          v-model="name"
          data-test="editor-name"
          :placeholder="t('e.g. GitHub deploy token')"
          :autofocus="true"
        />
        <span v-if="nameError" class="block text-xs text-destructive" role="alert">{{ nameError }}</span>
      </label>

      <p v-if="tier === 'top'" class="text-muted-foreground" data-test="top-rename">
        {{ t("Only the name of a top secret can be changed in the app. Its value stays as it is.") }}
      </p>

      <!-- Secret values never take the webview's plain clipboard path: no
           copy or cut out of them (paste in is fine). -->
      <div v-for="f in fields" :key="f.key" class="space-y-1.5" :data-test="`editor-field-${f.key}`">
        <div class="flex items-center gap-2">
          <label
            :for="`editor-${f.key}`"
            class="flex-1 text-xs font-medium tracking-label text-muted-foreground uppercase"
            >{{ fieldLabel(f.key) }}</label
          >
          <Button
            v-if="f.secret"
            variant="ghost"
            size="sm"
            :data-test="`editor-show-${f.key}`"
            @click="shown = { ...shown, [f.key]: !shown[f.key] }"
          >
            {{ shown[f.key] ? t("Hide") : t("Show") }}
          </Button>
        </div>
        <textarea
          v-if="multilineField(f.key)"
          :id="`editor-${f.key}`"
          v-model="f.value"
          rows="4"
          autocomplete="off"
          autocapitalize="off"
          spellcheck="false"
          class="w-full min-w-0 rounded-md border border-input bg-transparent px-3 py-2 text-sm outline-none focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/30"
          :class="[f.secret ? 'font-mono' : '', f.secret && !shown[f.key] ? 'masked' : '']"
          :data-test="`editor-input-${f.key}`"
          @copy="f.secret && $event.preventDefault()"
          @cut="f.secret && $event.preventDefault()"
          @dragstart="f.secret && $event.preventDefault()"
        />
        <TextInput
          v-else
          :id="`editor-${f.key}`"
          v-model="f.value"
          :type="f.secret && !shown[f.key] ? 'password' : 'text'"
          :placeholder="f.key === 'url' ? 'https://' : undefined"
          :class="f.secret ? 'font-mono' : ''"
          :data-test="`editor-input-${f.key}`"
          @copy="f.secret && $event.preventDefault()"
          @cut="f.secret && $event.preventDefault()"
          @dragstart="f.secret && $event.preventDefault()"
        />
      </div>
    </template>

    <p class="text-xs text-muted-foreground">
      {{ t("Encrypted on this computer before it is saved. The server never sees the contents.") }}
    </p>

    <div
      v-if="leaving"
      class="space-y-2 rounded-md border border-border p-3"
      role="alertdialog"
      :aria-label="t('Discard changes?')"
      data-test="discard"
    >
      <p class="font-medium">{{ t("Discard changes?") }}</p>
      <p class="text-muted-foreground">{{ t("What you typed here is not saved.") }}</p>
      <div class="flex gap-2">
        <Button size="sm" variant="destructive" data-test="discard-yes" @click="discard">{{ t("Discard") }}</Button>
        <Button size="sm" variant="outline" data-test="discard-no" @click="leaving = null">
          {{ t("Keep editing") }}
        </Button>
      </div>
    </div>

    <p v-if="error" class="text-destructive" role="alert" data-test="editor-error">{{ error }}</p>

    <div class="flex gap-2">
      <Button type="submit" data-test="editor-save" :disabled="saving || !ready">
        {{ saving ? t("Saving…") : t("Save") }}
      </Button>
      <Button variant="ghost" data-test="editor-cancel" :disabled="saving" @click="cancel">{{ t("Cancel") }}</Button>
    </div>
  </form>
</template>

<style scoped>
/* A secret in a text area, hidden until shown (WebKit and Chromium both read this). */
.masked {
  -webkit-text-security: disc;
}
</style>
