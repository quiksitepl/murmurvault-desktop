<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from "vue";
import ProbePanel from "./components/ProbePanel.vue";
import SignInView from "./components/SignInView.vue";
import VaultShell from "./components/VaultShell.vue";
import Button from "./ui/Button.vue";
import { locale, pickLocale, setLocale, t } from "./lib/i18n";
import { probeStatus } from "./lib/probe";
import {
  newerStatus,
  onSessionChanged,
  sessionStatus,
  type SessionStatus,
  setLocale as sendLocale,
} from "./lib/session";
import { onClipboardClearFailed, onCopyClearedClipboard, pushTrayLabels } from "./lib/shell";

const status = ref<SessionStatus | null>(null);
/** Changes with every new session: the vault view never outlives its session. */
const sessionKey = ref(0);
const probe = ref(false);
const showProbe = ref(false);
/** Quit was held: a copied secret is still on the clipboard. */
const clearFailed = ref(false);
/** A copy stopped after clearing the clipboard: the earlier contents are gone. */
const copyCleared = ref(false);
const unlisteners: Array<() => void> = [];

const apply = (next: SessionStatus) => {
  const before = status.value;
  const after = newerStatus(before, next);
  if (after === before) return;
  if (after.state === "signedIn" && before?.state !== "signedIn") sessionKey.value = after.revision;
  status.value = after;
};

// The account's language (set on the web), else the OS language.
watch(
  () => status.value?.me?.locale,
  (account) => setLocale(pickLocale(account, navigator.languages)),
  { immediate: true },
);
watch(
  locale,
  (l) => {
    void sendLocale(l).catch(() => {});
    void pushTrayLabels();
  },
  { immediate: true },
);

onMounted(async () => {
  unlisteners.push(await onSessionChanged(apply));
  unlisteners.push(await onClipboardClearFailed(() => (clearFailed.value = true)));
  unlisteners.push(await onCopyClearedClipboard(() => (copyCleared.value = true)));
  apply(await sessionStatus());
  probe.value = (await probeStatus().catch(() => null))?.probe_build === true;
});
onBeforeUnmount(() => unlisteners.forEach((off) => off()));
</script>

<template>
  <div
    v-if="clearFailed"
    class="flex items-start gap-3 border-b border-border bg-background px-4 py-3 text-destructive"
    role="alert"
    data-test="clear-failed"
  >
    <p class="flex-1">
      {{
        t(
          "MurmurVault couldn't make sure a copied value is gone from the clipboard (another app may be using it, or a copy was still finishing). Quit again to quit anyway.",
        )
      }}
    </p>
    <Button variant="outline" size="sm" data-test="clear-failed-dismiss" @click="clearFailed = false">
      {{ t("OK") }}
    </Button>
  </div>
  <div
    v-if="copyCleared"
    class="flex items-start gap-3 border-b border-border bg-background px-4 py-3 text-destructive"
    role="alert"
    data-test="copy-cleared"
  >
    <p class="flex-1">
      {{ t("Nothing was copied, and the clipboard was cleared: the entry changed, its vault locked, or the clipboard refused the copy.") }}
    </p>
    <Button variant="outline" size="sm" data-test="copy-cleared-dismiss" @click="copyCleared = false">
      {{ t("OK") }}
    </Button>
  </div>
  <ProbePanel v-if="probe && showProbe" @close="showProbe = false" />
  <VaultShell
    v-else-if="status?.state === 'signedIn'"
    :key="sessionKey"
    :status="status"
    :probe="probe"
    @probe="showProbe = true"
  />
  <SignInView v-else :status="status" :probe="probe" @status="apply" @probe="showProbe = true" />
</template>
