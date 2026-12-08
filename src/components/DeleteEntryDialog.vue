<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref } from "vue";
import { t } from "../lib/i18n";
import type { Item } from "../lib/unlock";
import type { VaultRef } from "../lib/vaults";
import { type Confirm, vaultEntryDelete, writeErrorMessage } from "../lib/writes";
import Button from "../ui/Button.vue";
import Icon from "../ui/Icon.vue";
import TextInput from "../ui/TextInput.vue";

/**
 * Delete an entry once the person confirms it (plan Q15): Touch ID / Windows Hello when quick
 * unlock is on for the vault, else (or instead) the vault passphrase. Rust checks either gives the
 * vault's resident key before it sends the delete.
 */
const props = defineProps<{
  vault: VaultRef;
  item: Item;
  team: boolean;
  /** "Touch ID" / "Windows Hello" when quick unlock is on for this vault and usable now. */
  quickMethod: string | null;
}>();
const emit = defineEmits<{ deleted: []; close: [] }>();

const passphrase = ref("");
const busy = ref(false);
const error = ref<string | null>(null);
const dialog = ref<HTMLElement | null>(null);
let alive = true;

const run = async (confirm: Confirm) => {
  if (busy.value) return;
  busy.value = true;
  error.value = null;
  try {
    await vaultEntryDelete(props.vault, props.item.id, props.item.revision, confirm);
    if (alive) emit("deleted");
  } catch (e) {
    if (alive) error.value = writeErrorMessage(e);
  } finally {
    if (alive) busy.value = false;
  }
};

// The OS prompt's text (macOS shows "MurmurVault is trying to …").
const withQuick = () => run({ method: "quick", prompt: t("delete “:name”", { name: props.item.name }) });
const withPassphrase = () => {
  if (busy.value) return;
  const secret = passphrase.value;
  passphrase.value = "";
  if (secret) void run({ method: "passphrase", passphrase: secret });
};

const close = () => {
  if (!busy.value) emit("close");
};

const onKeydown = (e: KeyboardEvent) => {
  if (e.key === "Escape") {
    e.preventDefault();
    close();
    return;
  }
  // Modal: no in-app shortcut acts behind it.
  if (e.metaKey || e.ctrlKey) e.stopPropagation();
};

// Modal like the shortcuts dialog: nothing behind it takes focus or clicks.
let background: HTMLElement | null = null;
let opener: HTMLElement | null = null;
onMounted(() => {
  opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  background = document.getElementById("app");
  if (background?.inert) background = null;
  if (background) background.inert = true;
  window.addEventListener("keydown", onKeydown, true);
  // The passphrase field first: a stray Enter or Space never confirms.
  void nextTick(() => dialog.value?.querySelector<HTMLElement>("input")?.focus());
});
onBeforeUnmount(() => {
  alive = false;
  passphrase.value = "";
  if (background) background.inert = false;
  opener?.focus();
  window.removeEventListener("keydown", onKeydown, true);
});
</script>

<template>
  <Teleport to="body">
    <div class="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-6" @click.self="close">
      <section
        ref="dialog"
        role="alertdialog"
        aria-modal="true"
        :aria-label="t('Delete this secret?')"
        class="w-full max-w-md space-y-4 rounded-lg border border-border bg-background p-6"
        data-test="delete-dialog"
      >
        <h2 class="text-lg font-semibold">{{ t("Delete this secret?") }}</h2>
        <p class="font-medium break-words">{{ item.name }}</p>
        <p class="text-muted-foreground">
          {{
            team
              ? t("It is removed for everyone with access to this vault, on every device. This cannot be undone.")
              : t("It is removed from the server and from every device. This cannot be undone.")
          }}
        </p>

        <Button
          v-if="quickMethod"
          variant="destructive"
          class="w-full"
          data-test="delete-quick"
          :disabled="busy"
          @click="withQuick"
        >
          <Icon name="fingerprint" />
          {{ t("Delete with :method", { method: quickMethod }) }}
        </Button>

        <form class="space-y-3" data-test="delete-form" @submit.prevent="withPassphrase">
          <p class="text-muted-foreground">
            {{ quickMethod ? t("Or enter the vault passphrase to confirm.") : t("Enter the vault passphrase to confirm.") }}
          </p>
          <TextInput
            v-model="passphrase"
            type="password"
            data-test="delete-passphrase"
            :placeholder="t('Vault passphrase')"
          />
          <Button
            type="submit"
            class="w-full"
            :variant="quickMethod ? 'outline' : 'destructive'"
            data-test="delete-submit"
            :disabled="busy || !passphrase"
          >
            <Icon name="trash" />
            {{ busy ? t("Deleting…") : t("Delete") }}
          </Button>
        </form>

        <p v-if="error" class="text-destructive" role="alert" data-test="delete-error">{{ error }}</p>

        <div class="flex justify-end">
          <Button variant="ghost" data-test="delete-cancel" :disabled="busy" @click="close">{{ t("Cancel") }}</Button>
        </div>
      </section>
    </div>
  </Teleport>
</template>
