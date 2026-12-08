<script setup lang="ts">
import { ref } from "vue";
import { errorMessage } from "../lib/errors";
import { locale, t } from "../lib/i18n";
import { type SessionStatus, signIn, signInCancel, type SignInPages } from "../lib/session";
import Button from "../ui/Button.vue";
import Icon from "../ui/Icon.vue";
import UpdateActions from "./UpdateActions.vue";

const props = defineProps<{ status: SessionStatus | null; probe: boolean }>();
const emit = defineEmits<{ status: [status: SessionStatus]; probe: [] }>();
const error = ref<string | null>(null);

/** The browser tab shown after the redirect, in the app's language. */
const pages = (): SignInPages => ({
  lang: locale.value,
  successTitle: t("Return to MurmurVault"),
  successBody: t("Finish signing in in the app. You can close this tab."),
  deniedTitle: t("Sign-in cancelled"),
  deniedBody: t("You can close this tab. Start signing in again from the app."),
  invalidTitle: t("This sign-in link is not valid"),
  invalidBody: t("Start signing in again from the app."),
});

const start = async () => {
  error.value = null;
  try {
    emit("status", await signIn(pages()));
  } catch (e) {
    error.value = errorMessage(e);
  }
};
const cancel = () => signInCancel().catch(() => {});

const reasons: Record<NonNullable<SessionStatus["signedOutReason"]>, () => string> = {
  revoked: () => t("This device was signed out. Sign in again."),
  remoteRevokeFailed: () =>
    t(
      "Signed out on this computer, but the server could not be reached. Remove this device in Settings → Authentication on the web.",
    ),
  tokenStoreUnavailable: () => t("Could not use this computer’s credential store. Try again."),
};
const reason = () => (props.status?.signedOutReason ? reasons[props.status.signedOutReason]() : null);
</script>

<template>
  <main class="flex h-full items-center justify-center p-6">
    <div class="w-full max-w-sm space-y-6 text-center">
      <div class="flex flex-col items-center gap-3">
        <Icon name="shield" :size="36" />
        <h1 class="text-xl font-semibold tracking-tight">murmurvault</h1>
        <p class="text-muted-foreground">{{ t("Sign in with your browser to open your vaults on this computer.") }}</p>
      </div>

      <div v-if="status?.signingIn" class="space-y-3" data-test="waiting">
        <p>{{ t("Waiting for the browser…") }}</p>
        <Button variant="outline" class="w-full" @click="cancel">{{ t("Cancel") }}</Button>
      </div>
      <Button v-else class="w-full" data-test="sign-in" :disabled="!status" @click="start">
        <Icon name="external" />
        {{ t("Sign in with browser") }}
      </Button>

      <p v-if="reason()" class="rounded-md bg-warning-surface p-3 text-left text-xs text-warning" data-test="reason">
        {{ reason() }}
      </p>
      <p
        v-if="status?.wipePending"
        class="rounded-md bg-warning-surface p-3 text-left text-xs text-warning"
        data-test="wipe-pending"
      >
        {{
          t(
            "The previous account’s data is not fully deleted from this computer. Sign in again to retry. If this stays, remove this device in Settings → Authentication on the web.",
          )
        }}
      </p>
      <div v-if="status?.upgradeRequired" class="space-y-2 text-xs text-warning" data-test="upgrade-required">
        <p>{{ t("This version of the app is no longer supported. Update the app.") }}</p>
        <div class="flex justify-center"><UpdateActions /></div>
      </div>
      <p v-if="error" class="text-destructive" role="alert" data-test="sign-in-error">{{ error }}</p>
      <p class="font-mono text-xs text-muted-foreground">{{ status?.server }}</p>
      <button v-if="probe" type="button" class="text-xs text-muted-foreground underline" @click="emit('probe')">
        Probe
      </button>
    </div>
  </main>
</template>
