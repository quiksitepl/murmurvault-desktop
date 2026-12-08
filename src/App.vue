<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import ProbePanel from "./components/ProbePanel.vue";
import SignInView from "./components/SignInView.vue";
import UpdateActions from "./components/UpdateActions.vue";
import VaultShell from "./components/VaultShell.vue";
import Button from "./ui/Button.vue";
import { locale, pickLocale, setLocale, t } from "./lib/i18n";
import { type HotkeyStatus, probeStatus } from "./lib/probe";
import {
  newerStatus,
  onSessionChanged,
  sessionStatus,
  type SessionStatus,
  setLocale as sendLocale,
} from "./lib/session";
import { pickedLocale, settingsGet } from "./lib/settings";
import { onClipboardClearFailed, onCopyClearedClipboard, pushTrayLabels } from "./lib/shell";
import { checkUpdate, followUpdates, updates } from "./lib/updates";

const status = ref<SessionStatus | null>(null);
/** Changes with every new session: the vault view never outlives its session. */
const sessionKey = ref(0);
const probe = ref(false);
const showProbe = ref(false);
/** Quit was held: a copied secret is still on the clipboard. */
const clearFailed = ref(false);
/** A copy stopped after clearing the clipboard: the earlier contents are gone. */
const copyCleared = ref(false);
/** Global shortcuts the OS refused (plan Q9: never silent). */
const hotkeysFailed = ref<HotkeyStatus[]>([]);
const hotkeysDismissed = ref(false);
const actionName = (action: HotkeyStatus["action"]) => (action === "palette" ? t("Search palette") : t("Auto-type"));
const unlisteners: Array<() => void> = [];
/** The update version the person put off ("Later"); a newer one shows again. */
const updateDismissed = ref<string | null>(null);
const updateOffered = computed(() => {
  const s = updates.value;
  // The 426 notice offers the same actions: one place is enough then.
  if (!s?.available || s.available === updateDismissed.value || status.value?.upgradeRequired) return null;
  return s.available;
});

const apply = (next: SessionStatus) => {
  const before = status.value;
  const after = newerStatus(before, next);
  if (after === before) return;
  if (after.state === "signedIn" && before?.state !== "signedIn") sessionKey.value = after.revision;
  status.value = after;
};

// The language picked in Settings here, else the account's (set on the web), else the OS language.
watch(
  () => [pickedLocale.value, status.value?.me?.locale] as const,
  ([picked, account]) => setLocale(pickLocale(picked ?? account, navigator.languages)),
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

// 426 (plan Q8 backstop): look for the update at once, so the notice can offer it.
watch(
  () => [status.value?.upgradeRequired === true, updates.value?.channel] as const,
  ([refused, channel]) => {
    if (refused && channel === "github" && !updates.value?.available) {
      // Rust reports the result through the update event.
      void checkUpdate().catch(() => {});
    }
  },
);

onMounted(async () => {
  unlisteners.push(await onSessionChanged(apply));
  unlisteners.push(await followUpdates());
  unlisteners.push(await onClipboardClearFailed(() => (clearFailed.value = true)));
  unlisteners.push(await onCopyClearedClipboard(() => (copyCleared.value = true)));
  // The language picked here first: the first screen is already in it.
  const settings = await settingsGet().catch(() => null);
  if (settings?.locale && pickedLocale.value === null) pickedLocale.value = settings.locale;
  apply(await sessionStatus());
  const probed = await probeStatus().catch(() => null);
  probe.value = probed?.probe_build === true;
  hotkeysFailed.value = (probed?.hotkeys ?? []).filter((h) => !h.registered);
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
  <div
    v-if="hotkeysFailed.length > 0 && !hotkeysDismissed"
    class="flex items-start gap-3 border-b border-border bg-warning-surface px-4 py-3 text-warning"
    role="alert"
    data-test="hotkeys-failed"
  >
    <div class="flex-1 space-y-1">
      <p v-for="h in hotkeysFailed" :key="h.action">
        {{
          t("The shortcut :shortcut (:action) could not be set up. Another app or the system may be using it.", {
            shortcut: h.label,
            action: actionName(h.action),
          })
        }}
      </p>
    </div>
    <Button variant="outline" size="sm" data-test="hotkeys-failed-dismiss" @click="hotkeysDismissed = true">
      {{ t("OK") }}
    </Button>
  </div>
  <div
    v-if="updateOffered"
    class="flex items-start gap-3 border-b border-border bg-background px-4 py-3"
    data-test="update-available"
  >
    <div class="flex-1 space-y-2">
      <p>{{ t("MurmurVault :version is available.", { version: updateOffered }) }}</p>
      <UpdateActions />
    </div>
    <Button variant="ghost" size="sm" data-test="update-later" @click="updateDismissed = updateOffered">
      {{ t("Later") }}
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
