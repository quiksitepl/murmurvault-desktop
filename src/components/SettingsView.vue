<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import { errorMessage } from "../lib/errors";
import { LOCALES, type Locale, locale, setLocale, t } from "../lib/i18n";
import { type Me, openWeb, signOut } from "../lib/session";
import {
  accountSetLocale,
  type LaunchAtLogin,
  pickedLocale,
  settingsGet,
  settingsOpenLoginItems,
  settingsSetCaptureExclusion,
  settingsSetCrashReports,
  settingsSetClipboard,
  settingsSetLaunchAtLogin,
} from "../lib/settings";
import type { useVaultShell } from "../lib/vaultShell";
import { recallSetEnabled, recallStatus } from "../lib/unlock";
import { updates } from "../lib/updates";
import type { VaultRef, VaultSummary } from "../lib/vaults";
import Button from "../ui/Button.vue";
import Icon from "../ui/Icon.vue";
import SecurityActivity from "./SecurityActivity.vue";
import ShortcutsDialog from "./ShortcutsDialog.vue";
import UpdateActions from "./UpdateActions.vue";

/**
 * Settings (plan Q23): the account, security activity, language, clipboard, shortcuts, quick unlock
 * per vault, launch at login, links to the web, sign out. Management the API doesn't have opens the
 * web (Q1).
 */
const props = defineProps<{ me: Me | null; shell: ReturnType<typeof useVaultShell> }>();

const page = ref<"settings" | "activity">("settings");
const error = ref<string | null>(null);
const showShortcuts = ref(false);
const isMac = navigator.userAgent.includes("Mac");

const guard = async (fn: () => Promise<unknown>) => {
  error.value = null;
  try {
    await fn();
  } catch (e) {
    error.value = errorMessage(e);
  }
};

// Language: switched here at once; the account gets it too (the server's emails follow).
const LOCALE_NAMES: Record<Locale, string> = { en: "English", pl: "Polski", de: "Deutsch" };
const localeNotSynced = ref(false);
/** A language was picked in this view: it reports for itself, not what Settings loaded. */
let chose = false;
const chooseLocale = async (l: Locale) => {
  chose = true;
  pickedLocale.value = l;
  setLocale(l);
  localeNotSynced.value = false;
  try {
    const { synced } = await accountSetLocale(l);
    // A newer choice may have been made meanwhile: it reports for itself.
    if (pickedLocale.value === l) localeNotSynced.value = !synced;
  } catch (e) {
    if (pickedLocale.value === l) error.value = errorMessage(e);
  }
};

// Clipboard (plan Q16).
const clipboardSecs = ref<number | null>(null);
const clipboardChoices = ref<number[]>([]);
const clipboardLabel = (secs: number) => {
  switch (secs) {
    case 0:
      return t("Never (until the vault locks)");
    case 10:
      return t("After 10 seconds");
    case 30:
      return t("After 30 seconds");
    case 60:
      return t("After 1 minute");
    case 120:
      return t("After 2 minutes");
    default:
      return `${secs} s`;
  }
};
const chooseClipboard = (secs: number) =>
  guard(async () => {
    const before = clipboardSecs.value;
    clipboardSecs.value = secs;
    try {
      await settingsSetClipboard(secs);
    } catch (e) {
      clipboardSecs.value = before;
      throw e;
    }
  });

// Privacy (plan Q18): hidden from capture by default; crash reports only if opted in.
const captureExclusion = ref<boolean | null>(null);
const crashReports = ref<boolean | null>(null);
/** The capture setting didn't take on every window. */
const captureFailed = ref(false);
/** Crash reports are off for this run, but that couldn't be saved. */
const crashUnsaved = ref(false);
/**
 * While one is applied, both boxes are aria-disabled, not disabled: a disabled box drops keyboard
 * focus, and `toggle` ignores a click meanwhile anyway.
 *
 * The privacy change Rust is applying: its box shows neither on nor off (Rust may have changed it
 * already, or not yet). One at a time: a quick second click waits for the first to land.
 */
const pending = ref<"capture" | "crash" | null>(null);
const privacyBusy = computed(() => pending.value !== null);
/**
 * Shows only what Rust confirmed: the box stays as it was until Rust answers (a click alone changes
 * nothing). A failed change leaves it as it was (Rust changed nothing), then shows what Rust says
 * holds.
 */
const toggle = (
  which: "capture" | "crash",
  ev: Event,
  state: typeof captureExclusion,
  save: (on: boolean) => Promise<void>,
  { saved = () => {}, failed = async () => {} }: { saved?: () => void; failed?: () => Promise<void> } = {},
) =>
  guard(async () => {
    const box = ev.target as HTMLInputElement;
    if (state.value === null) return;
    const before = state.value;
    // The click ticked the box already: back until Rust says. A click also clears `indeterminate`,
    // which Vue doesn't restore while the bound value stays the same.
    box.checked = before;
    box.indeterminate = pending.value === which;
    if (privacyBusy.value) return;
    pending.value = which;
    try {
      await save(!before);
      state.value = !before;
      saved();
    } catch (e) {
      await failed();
      throw e;
    } finally {
      pending.value = null;
    }
  });
/**
 * After a failed change: what holds now, as Rust has it. If even that can't be read, the warning
 * shows (`unknown`): what holds can't be known, so it isn't shown as fine.
 */
const reloadPrivacy = (unknown: () => void) => reread().catch(unknown);
const reread = async () => {
  const s = await settingsGet();
  captureExclusion.value = s.captureExclusion;
  captureFailed.value = s.captureExclusionFailed;
  crashReports.value = s.crashReports;
  crashUnsaved.value = s.crashReportsUnsaved;
};
const toggleCapture = (ev: Event) =>
  toggle("capture", ev, captureExclusion, settingsSetCaptureExclusion, {
    saved: () => (captureFailed.value = false),
    failed: () => reloadPrivacy(() => (captureFailed.value = true)),
  });
const toggleCrashReports = (ev: Event) =>
  toggle(
    "crash",
    ev,
    crashReports,
    // An opt-out that holds for this run but couldn't be saved: shown off, and said.
    async (on) => {
      crashUnsaved.value = !(await settingsSetCrashReports(on));
    },
    { failed: () => reloadPrivacy(() => {}) },
  );

// Launch at login (default off).
const launch = ref<LaunchAtLogin | null>(null);
const launchBusy = ref(false);
const toggleLaunch = async () => {
  if (launchBusy.value || launch.value === null) return;
  launchBusy.value = true;
  await guard(async () => {
    launch.value = await settingsSetLaunchAtLogin(launch.value === "off");
  });
  launchBusy.value = false;
};

onMounted(() =>
  guard(async () => {
    const s = await settingsGet();
    clipboardSecs.value = s.clipboardClearSecs;
    clipboardChoices.value = s.clipboardChoices;
    launch.value = s.launchAtLogin;
    captureExclusion.value = s.captureExclusion;
    captureFailed.value = s.captureExclusionFailed;
    crashUnsaved.value = s.crashReportsUnsaved;
    crashReports.value = s.crashReports;
    // Still on its way since an earlier visit.
    if (s.localeUnsynced && !chose) localeNotSynced.value = true;
  }),
);

// Quick unlock per vault: on only from an unlocked vault (it needs the vault's key), off any time.
const quickMethod = computed(() =>
  props.shell.quick.value?.method === "windowsHello" ? "Windows Hello" : "Touch ID",
);
/** Vaults that can be opened: Private, and team memberships that are active. */
const openable = computed<VaultSummary[]>(() =>
  props.shell.allVaults.value.filter((v) => !v.team || v.team.status !== "pending"),
);
const quickOn = (v: VaultRef) => props.shell.quickOn(v);
const enableQuick = (v: VaultSummary) =>
  props.shell.enableQuickFor(
    { kind: v.kind, id: v.id },
    t("turn on :method for the vault “:name”", { method: quickMethod.value, name: v.name }),
  );
const disableQuick = (v: VaultSummary) => props.shell.disableQuickFor({ kind: v.kind, id: v.id });

// Security activity: a vault with quick unlock on and usable confirms with it.
const activityQuick = computed(() => {
  if (!props.shell.quickAvailable.value) return null;
  const v = openable.value.find((x) => quickOn(x));
  return v ? { vault: { kind: v.kind, id: v.id } as VaultRef, method: quickMethod.value } : null;
});
const vaultKey = (v: VaultRef) => `${v.kind}:${v.id}`;

// The 30-day passphrase check (plan Q14), per vault on this computer. A vault shows once Rust said
// whether it is on.
const recall = ref<Record<string, boolean>>({});
const loadRecall = (v: VaultRef) =>
  recallStatus({ kind: v.kind, id: v.id })
    .then((s) => {
      recall.value = { ...recall.value, [vaultKey(v)]: s.enabled };
    })
    .catch(() => {});
watch(
  () => openable.value.map(vaultKey).join(),
  () => openable.value.filter((v) => !(vaultKey(v) in recall.value)).forEach((v) => void loadRecall(v)),
  { immediate: true },
);
const recallVaults = computed(() => openable.value.filter((v) => vaultKey(v) in recall.value));
const toggleRecall = async (v: VaultSummary, ev: Event) => {
  const on = (ev.target as HTMLInputElement).checked;
  await guard(() => recallSetEnabled({ kind: v.kind, id: v.id }, on));
  // Whatever happened, the box shows what Rust has.
  await loadRecall(v);
  (ev.target as HTMLInputElement).checked = recall.value[vaultKey(v)] ?? on;
};

const signingOut = ref(false);
const doSignOut = async () => {
  if (signingOut.value) return;
  signingOut.value = true;
  await guard(signOut);
  signingOut.value = false;
};
</script>

<template>
  <SecurityActivity
    v-if="page === 'activity'"
    :vaults="openable"
    :quick="activityQuick"
    @back="page = 'settings'"
  />
  <div v-else class="mx-auto max-w-2xl space-y-6" data-test="settings">
    <h1 class="text-lg font-semibold">{{ t("Settings") }}</h1>
    <p v-if="error" class="rounded-md bg-destructive/10 p-3 text-sm text-destructive" role="alert" data-test="settings-error">
      {{ error }}
    </p>

    <!-- Account -->
    <section class="space-y-2">
      <h2 class="text-xs font-medium tracking-label text-muted-foreground uppercase">{{ t("Account") }}</h2>
      <div class="space-y-3 rounded-lg border border-border p-4">
        <div>
          <div class="font-medium">{{ me?.name }}</div>
          <div class="text-sm text-muted-foreground">{{ me?.email }}</div>
        </div>
        <div class="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" data-test="open-activity" @click="page = 'activity'">
            <Icon name="shield" />
            {{ t("Security activity") }}
          </Button>
          <Button variant="ghost" size="sm" @click="guard(() => openWeb({ page: 'settingsAuthentication' }))">
            <Icon name="external" />
            {{ t("Not you? Review signed-in devices on the web") }}
          </Button>
        </div>
      </div>
    </section>

    <!-- Language -->
    <section class="space-y-2">
      <h2 class="text-xs font-medium tracking-label text-muted-foreground uppercase">{{ t("Language") }}</h2>
      <div class="flex gap-2" role="radiogroup" :aria-label="t('Language')">
        <button
          v-for="l in LOCALES"
          :key="l"
          type="button"
          role="radio"
          :aria-checked="l === locale"
          :data-test="`locale-${l}`"
          class="h-9 flex-1 rounded-md border border-border text-sm font-medium"
          :class="l === locale ? 'bg-primary text-primary-foreground' : 'hover:bg-accent'"
          @click="chooseLocale(l)"
        >
          {{ LOCALE_NAMES[l] }}
        </button>
      </div>
      <p v-if="localeNotSynced" class="text-sm text-warning" data-test="locale-not-synced">
        {{ t("Saved on this computer. Emails keep the old language until you are online.") }}
      </p>
    </section>

    <!-- Clipboard -->
    <section class="space-y-2">
      <h2 class="text-xs font-medium tracking-label text-muted-foreground uppercase">{{ t("Clipboard") }}</h2>
      <label class="block space-y-1 text-sm">
        <span class="text-muted-foreground">{{ t("Clear a copied value") }}</span>
        <select
          class="h-9 w-full rounded-md border border-input bg-transparent px-2 text-sm"
          data-test="clipboard-secs"
          :value="clipboardSecs ?? ''"
          :disabled="clipboardSecs === null"
          @change="chooseClipboard(Number(($event.target as HTMLSelectElement).value))"
        >
          <option v-for="secs in clipboardChoices" :key="secs" :value="secs">{{ clipboardLabel(secs) }}</option>
        </select>
      </label>
      <p class="text-xs text-muted-foreground">
        {{ t("Only if the clipboard still holds it. Locking the vault clears it too.") }}
      </p>
    </section>

    <!-- Shortcuts -->
    <section class="space-y-2">
      <h2 class="text-xs font-medium tracking-label text-muted-foreground uppercase">{{ t("Keyboard shortcuts") }}</h2>
      <Button variant="outline" size="sm" data-test="settings-shortcuts" @click="showShortcuts = true">
        <Icon name="keyboard" />
        {{ t("Change keyboard shortcuts") }}
      </Button>
    </section>

    <!-- Quick unlock -->
    <section class="space-y-2" data-test="settings-quick">
      <h2 class="text-xs font-medium tracking-label text-muted-foreground uppercase">{{ quickMethod }}</h2>
      <p v-if="!shell.quickAvailable.value" class="text-sm text-muted-foreground">
        {{ t(":method is not available on this computer.", { method: quickMethod }) }}
      </p>
      <ul v-else class="divide-y divide-border rounded-lg border border-border">
        <li v-for="v in openable" :key="vaultKey(v)" class="flex items-center gap-3 px-4 py-2" :data-test="`quick-${vaultKey(v)}`">
          <span class="min-w-0 flex-1 truncate">{{ v.name }}</span>
          <template v-if="quickOn(v)">
            <span class="text-xs text-success">{{ t("On") }}</span>
            <Button variant="ghost" size="sm" :disabled="shell.quickBusy.value" @click="disableQuick(v)">
              {{ t("Turn off") }}
            </Button>
          </template>
          <Button
            v-else-if="shell.isUnlocked(v)"
            variant="outline"
            size="sm"
            :disabled="shell.quickBusy.value"
            @click="enableQuick(v)"
          >
            {{ t("Turn on") }}
          </Button>
          <span v-else class="text-xs text-muted-foreground">{{ t("Unlock the vault to turn it on.") }}</span>
        </li>
      </ul>
      <p v-if="shell.error.value" class="text-sm text-destructive" role="alert">{{ shell.error.value }}</p>
    </section>

    <!-- Passphrase check -->
    <section v-if="recallVaults.length > 0" class="space-y-2" data-test="settings-recall">
      <h2 class="text-xs font-medium tracking-label text-muted-foreground uppercase">{{ t("Passphrase reminder") }}</h2>
      <ul class="divide-y divide-border rounded-lg border border-border">
        <li v-for="v in recallVaults" :key="vaultKey(v)">
          <label class="flex items-center gap-3 px-4 py-2 text-sm">
            <input
              type="checkbox"
              :data-test="`recall-${vaultKey(v)}`"
              :checked="recall[vaultKey(v)]"
              @change="toggleRecall(v, $event)"
            />
            <span class="min-w-0 flex-1 truncate">{{ v.name }}</span>
          </label>
        </li>
      </ul>
      <p class="text-xs text-muted-foreground">{{ t("Every 30 days, ask me to type the passphrase once.") }}</p>
    </section>

    <!-- Launch at login -->
    <section v-if="launch !== null && launch !== 'unsupported'" class="space-y-2" data-test="settings-launch">
      <h2 class="text-xs font-medium tracking-label text-muted-foreground uppercase">{{ t("Startup") }}</h2>
      <label class="flex items-center gap-3 text-sm">
        <input
          type="checkbox"
          data-test="launch-at-login"
          :checked="launch === 'on' || launch === 'needsApproval'"
          :disabled="launchBusy || launch === 'blocked'"
          @change="toggleLaunch"
        />
        {{ t("Open MurmurVault when you sign in to this computer") }}
      </label>
      <p v-if="launch === 'needsApproval'" class="text-sm text-warning">
        {{ t("Allow MurmurVault in System Settings → Login Items.") }}
        <button type="button" class="underline" @click="guard(settingsOpenLoginItems)">{{ t("Open System Settings") }}</button>
      </p>
      <p v-if="launch === 'blocked'" class="text-sm text-muted-foreground">
        {{ t("Turned off in Task Manager → Startup apps. Turn it on there.") }}
      </p>
    </section>

    <!-- Privacy -->
    <section v-if="captureExclusion !== null" class="space-y-3" data-test="settings-privacy">
      <h2 class="text-xs font-medium tracking-label text-muted-foreground uppercase">{{ t("Privacy") }}</h2>
      <div class="space-y-1">
        <label class="flex items-center gap-3 text-sm">
          <input
            type="checkbox"
            data-test="capture-exclusion"
            :checked="captureExclusion"
            :indeterminate="pending === 'capture'"
            :aria-busy="pending === 'capture'"
            :aria-disabled="privacyBusy"
            @change="toggleCapture"
          />
          {{ t("Hide MurmurVault from screenshots and screen sharing") }}
        </label>
        <p v-if="isMac" class="pl-7 text-xs text-muted-foreground" data-test="capture-mac-note">
          {{ t("Some screen recorders on macOS can still see it.") }}
        </p>
        <p v-if="captureFailed" class="pl-7 text-xs text-destructive" role="alert" data-test="capture-exclusion-failed">
          {{ t("This didn't take on every window. Turn it off and on to try again.") }}
        </p>
      </div>
      <div class="space-y-1">
        <label class="flex items-center gap-3 text-sm">
          <input
            type="checkbox"
            data-test="crash-reports"
            :checked="crashReports ?? false"
            :indeterminate="pending === 'crash'"
            :aria-busy="pending === 'crash'"
            :aria-disabled="privacyBusy"
            @change="toggleCrashReports"
          />
          {{ t("Send crash reports") }}
        </label>
        <p class="pl-7 text-xs text-muted-foreground">
          {{ t("Only error codes, where in the app they happened, the app version and the OS. Never your vaults, entries, names or email.") }}
        </p>
        <p v-if="crashUnsaved" class="pl-7 text-xs text-destructive" role="alert" data-test="crash-reports-unsaved">
          {{ t("Off until MurmurVault restarts. This couldn't be saved.") }}
        </p>
      </div>
    </section>

    <!-- Updates (plan Q8): in place on macOS, the Microsoft Store on Windows -->
    <section v-if="updates" class="space-y-2" data-test="settings-updates">
      <h2 class="text-xs font-medium tracking-label text-muted-foreground uppercase">{{ t("Updates") }}</h2>
      <p class="text-sm">{{ t("Version :version", { version: updates.current }) }}</p>
      <p v-if="updates.channel === 'github' && updates.available" class="text-sm" data-test="settings-update-available">
        {{ t("MurmurVault :version is available.", { version: updates.available }) }}
      </p>
      <p v-if="updates.channel === 'store'" class="text-xs text-muted-foreground">
        {{ t("MurmurVault updates through the Microsoft Store.") }}
      </p>
      <p v-if="updates.channel === 'none'" class="text-xs text-muted-foreground" data-test="settings-update-none">
        {{ t("This build doesn't update itself.") }}
      </p>
      <UpdateActions />
    </section>

    <!-- On the web -->
    <section class="space-y-2">
      <h2 class="text-xs font-medium tracking-label text-muted-foreground uppercase">{{ t("On the web") }}</h2>
      <div class="flex flex-wrap gap-2">
        <Button variant="ghost" size="sm" @click="guard(() => openWeb({ page: 'settings' }))">
          <Icon name="external" />
          {{ t("Account settings") }}
        </Button>
        <Button variant="ghost" size="sm" @click="guard(() => openWeb({ page: 'accountDeletion' }))">
          <Icon name="external" />
          {{ t("Delete account") }}
        </Button>
        <Button variant="ghost" size="sm" @click="guard(() => openWeb({ page: 'privacy' }))">
          <Icon name="external" />
          {{ t("Privacy policy") }}
        </Button>
      </div>
    </section>

    <Button variant="outline" data-test="settings-sign-out" :disabled="signingOut" @click="doSignOut">
      <Icon name="log-out" />
      {{ t("Sign out") }}
    </Button>

    <ShortcutsDialog v-if="showShortcuts" @close="showShortcuts = false" />
  </div>
</template>
