<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { errorMessage } from "../lib/errors";
import { t } from "../lib/i18n";
import { paletteOpenMain } from "../lib/palette";
import { isCommandError } from "../lib/session";
import {
  type QuickStatus,
  quickUnlockStatus,
  sameVault,
  vaultUnlockPasskey,
  vaultUnlockPassphrase,
  vaultUnlockQuick,
} from "../lib/unlock";
import { onVaultsChanged, type VaultLists, type VaultRef, type VaultSummary, vaultsList } from "../lib/vaults";
import Button from "../ui/Button.vue";
import Icon from "../ui/Icon.vue";
import TextInput from "../ui/TextInput.vue";

/**
 * The palette's unlock (nothing is unlocked): the main window's unlock screen in small, with the
 * same commands. Touch ID / Windows Hello where it is on for the vault, a passkey where one is
 * linked, the passphrase always. `waiting`: auto-type holds the field it was pressed in and goes
 * on once this unlocks. `promptAt`: a shortcut just opened the palette (that opening): Touch ID /
 * Windows Hello starts by itself, once, when it is on for exactly one vault here (with several,
 * the person picks). Mounted only while needed: nothing typed outlives it.
 */

const props = defineProps<{ waiting: boolean; promptAt?: number | null }>();
/** `busy`: an unlock is running (the palette keeps this mounted until it answers). */
const emit = defineEmits<{ unlocked: []; busy: [boolean] }>();

const lists = ref<VaultLists | null>(null);
const quick = ref<QuickStatus | null>(null);
const chosenKey = ref<string | null>(null);
const passphrase = ref("");
const busy = ref(false);
const error = ref<string | null>(null);
const root = ref<HTMLElement | null>(null);
let alive = true;
let off: (() => void) | null = null;

const keyOf = (r: VaultRef) => `${r.kind}:${r.id}`;
/** Vaults that can be unlocked: not a team invitation still pending, no team vaults while off. */
const vaults = computed<VaultSummary[]>(() =>
  lists.value
    ? [...lists.value.vaults, ...(lists.value.teamAvailable ? lists.value.teamVaults : [])].filter(
        (v) => v.team?.status !== "pending",
      )
    : [],
);
const chosen = computed(() => vaults.value.find((v) => keyOf(v) === chosenKey.value) ?? vaults.value[0] ?? null);
const quickOn = (r: VaultRef) =>
  !!quick.value?.available && quick.value.method !== null && quick.value.enrolled.some((v) => sameVault(v, r));
const quickHere = computed(() => chosen.value !== null && quickOn(chosen.value));
/** "Touch ID" / "Windows Hello": product names, not translated. */
const quickMethod = computed(() => (quick.value?.method === "windowsHello" ? "Windows Hello" : "Touch ID"));

/** The first thing to press: quick unlock where it is on, else the passphrase. */
const focusFirst = () =>
  void nextTick(() => {
    const el = root.value?.querySelector<HTMLElement>(
      quickHere.value ? "[data-test=palette-unlock-quick]" : "[data-test=palette-unlock-passphrase]",
    );
    el?.focus();
  });

const loadQuick = async () => {
  const status = await quickUnlockStatus().catch(() => null);
  if (alive) quick.value = status;
};

const load = async () => {
  const [l] = await Promise.all([vaultsList().catch(() => null), loadQuick()]);
  if (!alive) return;
  lists.value = l;
  // Keep the choice while it still exists; else a vault with quick unlock on, else the first.
  if (!vaults.value.some((v) => keyOf(v) === chosenKey.value)) {
    const first = vaults.value.find(quickOn) ?? vaults.value[0];
    chosenKey.value = first ? keyOf(first) : null;
  }
};

watch(busy, (b) => emit("busy", b));

// Another vault, another form: never carry a typed passphrase across.
watch(chosenKey, () => {
  passphrase.value = "";
  error.value = null;
  focusFirst();
});

/** An unlock nobody pressed for that didn't happen: the buttons are there, nothing to explain. */
const QUIET = ["E_QUICK_CANCELLED", "E_SUPERSEDED", "E_BUSY"];

const run = async (how: (r: VaultRef) => Promise<void>, unasked = false) => {
  const v = chosen.value;
  if (!v || busy.value) return;
  busy.value = true;
  error.value = null;
  try {
    await how({ kind: v.kind, id: v.id });
    if (alive) emit("unlocked");
  } catch (e) {
    if (alive) {
      if (!(unasked && isCommandError(e) && QUIET.includes(e.code))) error.value = errorMessage(e);
      focusFirst();
    }
  } finally {
    if (alive) busy.value = false;
  }
};

const submit = () => {
  const secret = passphrase.value;
  // The field empties at once: the passphrase goes straight to Rust.
  passphrase.value = "";
  if (secret) void run((r) => vaultUnlockPassphrase(r, secret));
};
const unlockPasskey = () => void run(vaultUnlockPasskey);
// The OS prompt's text (macOS shows "MurmurVault is trying to …").
const unlockQuick = async (opening: number | null = null) => {
  const name = chosen.value?.name ?? "";
  await run((r) => vaultUnlockQuick(r, t("unlock the vault “:name”", { name }), opening), opening !== null);
  // A stale or invalidated enrolment was dropped in Rust.
  await loadQuick();
};

onMounted(async () => {
  const unlisten = await onVaultsChanged((change) => {
    if (change.what === "lists") void load();
  });
  if (alive) off = unlisten;
  else unlisten();
  await load();
  if (!alive) return;
  focusFirst();
  const opening = props.promptAt ?? null;
  // Not over a passphrase already being typed. Rust starts it only with the focus here.
  if (opening !== null && quickHere.value && !passphrase.value && vaults.value.filter(quickOn).length === 1) {
    void unlockQuick(opening);
  }
});
onBeforeUnmount(() => {
  // Whatever still runs answers to no one now.
  if (busy.value) emit("busy", false);
  alive = false;
  passphrase.value = "";
  off?.();
});
</script>

<template>
  <div ref="root" class="m-auto w-full max-w-80 space-y-3 p-6" data-test="palette-unlock">
    <p class="text-center text-muted-foreground" data-test="palette-standing">
      {{ props.waiting ? t("Unlock a vault to fill this window.") : t("Unlock a vault to search it.") }}
    </p>

    <template v-if="chosen">
      <select
        v-if="vaults.length > 1"
        v-model="chosenKey"
        class="h-9 w-full rounded-md border border-input bg-background px-2 text-sm"
        data-test="palette-unlock-vault"
        :aria-label="t('Vault')"
        :disabled="busy"
      >
        <option v-for="v in vaults" :key="keyOf(v)" :value="keyOf(v)">{{ v.name }}</option>
      </select>
      <p v-else class="truncate text-center font-medium" data-test="palette-unlock-name">{{ chosen.name }}</p>

      <Button
        v-if="quickHere"
        class="w-full"
        data-test="palette-unlock-quick"
        :disabled="busy"
        @click="unlockQuick()"
      >
        <Icon name="fingerprint" />
        {{ t("Unlock with :method", { method: quickMethod }) }}
      </Button>
      <Button
        v-if="chosen.passkeys > 0"
        variant="outline"
        class="w-full"
        data-test="palette-unlock-passkey"
        :disabled="busy"
        @click="unlockPasskey"
      >
        <Icon name="key" />
        {{ t("Unlock with a passkey") }}
      </Button>
      <form class="flex gap-2" data-test="palette-unlock-form" @submit.prevent="submit">
        <TextInput
          v-model="passphrase"
          type="password"
          data-test="palette-unlock-passphrase"
          :placeholder="t('Vault passphrase')"
          :aria-label="t('Vault passphrase')"
        />
        <Button
          type="submit"
          :variant="quickHere ? 'outline' : undefined"
          data-test="palette-unlock-submit"
          :disabled="busy || !passphrase"
        >
          {{ busy ? t("Unlocking…") : t("Unlock") }}
        </Button>
      </form>
    </template>

    <div v-else-if="lists" class="space-y-3 text-center">
      <p class="text-muted-foreground" data-test="palette-unlock-none">{{ t("There is no vault to unlock here yet.") }}</p>
      <button
        type="button"
        class="rounded-md border border-border px-3 py-1.5 hover:bg-accent"
        data-test="palette-open-main"
        @click="paletteOpenMain"
      >
        {{ t("Open MurmurVault") }}
      </button>
    </div>

    <p v-if="error" class="text-center text-destructive" role="alert" data-test="palette-unlock-error">{{ error }}</p>
  </div>
</template>
