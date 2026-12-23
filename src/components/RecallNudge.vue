<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref } from "vue";
import { errorMessage } from "../lib/errors";
import { t } from "../lib/i18n";
import { isCommandError } from "../lib/session";
import { recallCheck, recallSnooze, recallStatus } from "../lib/unlock";
import type { VaultRef } from "../lib/vaults";
import Button from "../ui/Button.vue";
import TextInput from "../ui/TextInput.vue";

/**
 * Every 30 days: "do you still remember your passphrase?" (plan Q14). There is no recovery, so
 * this is the only warning before a forgotten passphrase becomes a lost vault. It blocks nothing;
 * "Not now" puts it off. Keyed by vault and unlock: another one asks afresh.
 */
const props = defineProps<{ vault: VaultRef }>();
const vault: VaultRef = { kind: props.vault.kind, id: props.vault.id };

const state = ref<"hidden" | "due" | "open" | "ok">("hidden");
const passphrase = ref("");
const checking = ref(false);
const error = ref<string | null>(null);
const form = ref<HTMLElement | null>(null);
let alive = true;
/** How long the confirmation stays. */
const OK_MS = 8_000;
let okTimer: ReturnType<typeof setTimeout> | undefined;

onMounted(async () => {
  const status = await recallStatus(vault).catch(() => null);
  if (alive && status?.due) state.value = "due";
});
onBeforeUnmount(() => {
  alive = false;
  clearTimeout(okTimer);
  passphrase.value = "";
});

const open = async () => {
  state.value = "open";
  await nextTick();
  form.value?.querySelector("input")?.focus();
};
const notNow = () => {
  state.value = "hidden";
  // Not saved: it asks again at the next unlock.
  recallSnooze(vault).catch(() => {});
};
const check = async () => {
  const secret = passphrase.value;
  if (checking.value || !secret) return;
  passphrase.value = "";
  checking.value = true;
  error.value = null;
  try {
    await recallCheck(vault, secret);
    if (!alive) return;
    state.value = "ok";
    okTimer = setTimeout(() => (state.value = "hidden"), OK_MS);
  } catch (e) {
    if (!alive) return;
    error.value =
      isCommandError(e) && e.code === "E_PASSPHRASE_INCORRECT"
        ? t(
            "That is not this vault’s passphrase. If you have forgotten it, change it on the web while the vault is unlocked.",
          )
        : errorMessage(e);
  } finally {
    if (alive) checking.value = false;
  }
};
</script>

<template>
  <p v-if="state === 'ok'" class="mx-3 mb-3 text-xs text-success" role="status" data-test="recall-ok">
    {{ t("Passphrase confirmed. We will ask again in 30 days.") }}
  </p>
  <section
    v-else-if="state !== 'hidden'"
    class="mx-3 mb-3 space-y-2 rounded-md bg-info-surface p-3 text-xs"
    data-test="recall-nudge"
  >
    <p class="font-medium text-info">{{ t("Do you still remember your passphrase?") }}</p>
    <p>
      {{
        t(
          "There is no way to recover a vault without its passphrase or a linked passkey. Check it now, it takes a second.",
        )
      }}
    </p>
    <form v-if="state === 'open'" ref="form" class="space-y-2" data-test="recall-form" @submit.prevent="check">
      <TextInput v-model="passphrase" type="password" data-test="recall-input" :placeholder="t('Vault passphrase')" />
      <p v-if="error" class="text-destructive" role="alert" data-test="recall-error">{{ error }}</p>
      <div class="flex gap-2">
        <Button type="submit" size="sm" data-test="recall-check" :disabled="checking || !passphrase">
          {{ checking ? t("Checking…") : t("Check") }}
        </Button>
        <Button type="button" size="sm" variant="ghost" data-test="recall-not-now" :disabled="checking" @click="notNow">
          {{ t("Not now") }}
        </Button>
      </div>
    </form>
    <div v-else class="flex gap-2">
      <Button size="sm" data-test="recall-start" @click="open">{{ t("Check now") }}</Button>
      <Button size="sm" variant="ghost" data-test="recall-not-now" @click="notNow">{{ t("Not now") }}</Button>
    </div>
  </section>
</template>
