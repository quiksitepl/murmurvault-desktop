<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from "vue";
import { errorMessage } from "../lib/errors";
import { t } from "../lib/i18n";
import { isCommandError } from "../lib/session";
import {
  formatCountdown,
  codeSent as wasCodeSent,
  markCodeSent,
  revealErrorMessage,
  type TopStatus,
  vaultEntryRevealTop,
  vaultRevealCode,
  vaultRevealVerify,
  vaultTopStatus,
} from "../lib/top";
import type { Item } from "../lib/unlock";
import type { VaultRef } from "../lib/vaults";
import Button from "../ui/Button.vue";
import Icon from "../ui/Icon.vue";
import TextInput from "../ui/TextInput.vue";

/**
 * The reveal of a top entry (plan Q6, Q23), as on mobile: an emailed code opens the vault's
 * reveal window, then a passkey tap reveals this entry. What it reveals stays in Rust; the parent
 * re-reads the entry on `revealed`.
 */
const props = defineProps<{ vault: VaultRef; item: Item }>();
const emit = defineEmits<{ revealed: [] }>();

const status = ref<TopStatus | null>(null);
/** A code was emailed for this vault and not used yet (kept across entries: codes are rationed). */
const codeSent = ref(wasCodeSent(props.vault));
const code = ref("");
const busy = ref(false);
const error = ref<string | null>(null);
/** When the window closes, on this computer's clock (ms); null when closed. */
const until = ref<number | null>(null);
const now = ref(Date.now());
let alive = true;
const tick = setInterval(() => {
  now.value = Date.now();
  if (until.value !== null && until.value <= now.value) until.value = null;
}, 1000);

const left = computed(() => (until.value === null ? 0 : Math.ceil((until.value - now.value) / 1000)));
const open = computed(() => until.value !== null && left.value > 0);

const openFor = (seconds: number | null) => {
  until.value = seconds ? Date.now() + seconds * 1000 : null;
  now.value = Date.now();
};

const load = async () => {
  try {
    const s = await vaultTopStatus(props.vault);
    if (!alive) return;
    status.value = s;
    openFor(s.window);
  } catch (e) {
    if (alive) error.value = errorMessage(e);
  }
};
void load();

const run = async (fn: () => Promise<void>, askingForCode = false) => {
  if (busy.value) return;
  busy.value = true;
  error.value = null;
  try {
    await fn();
  } catch (e) {
    const code = isCommandError(e) ? e.code : null;
    // The server closed the window, or the code can't be used any more:
    // start over from a new code (remembered even if this view went).
    const unusable =
      code === "E_REVEAL_WINDOW_CLOSED" || code === "E_REVEAL_CODE_EXPIRED" || code === "E_REVEAL_CODE_ATTEMPTS";
    if (unusable) markCodeSent(props.vault, false);
    if (!alive) return;
    if (unusable) codeSent.value = false;
    if (code === "E_REVEAL_WINDOW_CLOSED") until.value = null;
    error.value = revealErrorMessage(e, askingForCode);
  } finally {
    if (alive) busy.value = false;
  }
};

const sendCode = () =>
  run(async () => {
    await vaultRevealCode(props.vault);
    markCodeSent(props.vault, true);
    if (!alive) return;
    codeSent.value = true;
    code.value = "";
  }, true);

const verify = () =>
  run(async () => {
    const entered = code.value.trim();
    code.value = "";
    const { seconds } = await vaultRevealVerify(props.vault, entered);
    markCodeSent(props.vault, false);
    if (!alive) return;
    codeSent.value = false;
    openFor(seconds);
  });

const reveal = () =>
  run(async () => {
    await vaultEntryRevealTop(props.vault, props.item.id, props.item.revision);
    if (alive) emit("revealed");
  });

onBeforeUnmount(() => {
  alive = false;
  clearInterval(tick);
  code.value = "";
});
</script>

<template>
  <section class="mt-6 space-y-3 rounded-lg border border-border p-4" data-test="top-reveal">
    <template v-if="status && !status.shared">
      <p class="text-muted-foreground" data-test="top-not-shared">
        {{ t("The owner has not given you top-secret access yet.") }}
      </p>
    </template>
    <template v-else-if="status && !status.holders">
      <p class="text-muted-foreground" data-test="top-no-holder">
        {{
          vault.kind === "team"
            ? t("None of your passkeys for this team vault holds top-secret access yet. Set it up on the web.")
            : t("No linked passkey holds the top key.")
        }}
      </p>
    </template>
    <template v-else-if="status">
      <p class="text-muted-foreground">
        {{ t("Its value is sealed with the top key. Revealing it needs an emailed code and a passkey tap.") }}
      </p>

      <template v-if="open">
        <p class="text-sm" role="status" data-test="top-window">
          {{ t("Reveal window open for :time.", { time: formatCountdown(left) }) }}
        </p>
        <Button data-test="top-reveal-passkey" :disabled="busy" @click="reveal">
          <Icon name="fingerprint" />
          {{ t("Reveal with passkey") }}
        </Button>
      </template>
      <form v-else-if="codeSent" class="space-y-2" data-test="top-code-form" @submit.prevent="verify">
        <label for="top-code" class="block text-sm">{{ t("Enter the 6-digit code we emailed you.") }}</label>
        <TextInput
          id="top-code"
          v-model="code"
          inputmode="numeric"
          maxlength="6"
          class="max-w-40 font-mono tracking-widest"
          data-test="top-code"
        />
        <div class="flex flex-wrap gap-2">
          <Button type="submit" data-test="top-verify" :disabled="busy || code.trim().length !== 6">
            {{ t("Verify code") }}
          </Button>
          <Button variant="ghost" data-test="top-resend" :disabled="busy" @click="sendCode">
            {{ t("Send a new code") }}
          </Button>
        </div>
      </form>
      <Button v-else data-test="top-send-code" :disabled="busy" @click="sendCode">
        <Icon name="mail" />
        {{ t("Email me a code") }}
      </Button>
    </template>

    <p v-if="error" class="text-destructive" role="alert" data-test="top-error">{{ error }}</p>
  </section>
</template>
