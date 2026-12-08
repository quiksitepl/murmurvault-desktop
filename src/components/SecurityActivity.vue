<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import {
  type SecurityEvent,
  eventDetail,
  eventLabel,
  isSensitiveEvent,
  onSecurityActivityClosed,
  securityActivity,
  securityActivityClose,
  securityActivityConfirm,
} from "../lib/activity";
import { errorMessage } from "../lib/errors";
import { locale, t } from "../lib/i18n";
import { isCommandError, openWeb } from "../lib/session";
import { sameVault } from "../lib/unlock";
import type { VaultRef, VaultSummary } from "../lib/vaults";
import Button from "../ui/Button.vue";
import Icon from "../ui/Icon.vue";
import TextInput from "../ui/TextInput.vue";

/**
 * Security activity (plan Q23), as on mobile: asked for once the person confirmed it is them —
 * Touch ID / Windows Hello of a vault with quick unlock on, else a vault passphrase (checked on
 * this computer only). Rust keeps the gate; leaving this view closes it.
 */
const props = defineProps<{
  /** Vaults whose passphrase may confirm (Private, and team memberships that are active). */
  vaults: VaultSummary[];
  /** A vault with quick unlock on and usable now, with its method's name, if any. */
  quick: { vault: VaultRef; method: string } | null;
}>();
const emit = defineEmits<{ back: [] }>();

const open = ref(false);
const asking = ref(false);
const gateError = ref<string | null>(null);
const passphrase = ref("");
const chosen = ref<string>(props.vaults[0] ? `${props.vaults[0].kind}:${props.vaults[0].id}` : "");
const chosenVault = computed(() => props.vaults.find((v) => `${v.kind}:${v.id}` === chosen.value) ?? null);

const events = ref<SecurityEvent[]>([]);
const nextPage = ref<number | null>(1);
const loading = ref(false);
const listError = ref<string | null>(null);
let alive = true;
/** Bumped when the gate closes: answers from before are dropped. */
let generation = 0;

const closed = (e: unknown) => isCommandError(e) && e.code === "E_ACTIVITY_LOCKED";

const shut = () => {
  generation++;
  open.value = false;
  // A page still on its way is dropped; the next confirmation loads again.
  loading.value = false;
  events.value = [];
  nextPage.value = 1;
  listError.value = null;
};

const more = async () => {
  if (loading.value || nextPage.value === null) return;
  const mine = generation;
  loading.value = true;
  listError.value = null;
  try {
    const page = await securityActivity(nextPage.value);
    if (!alive || mine !== generation) return;
    // Pages are offsets over a growing list: a new event shifts a row onto the next page.
    const seen = new Set(events.value.map((e) => e.id));
    events.value = [...events.value, ...page.events.filter((e) => !seen.has(e.id))];
    nextPage.value = page.nextPage;
  } catch (e) {
    if (!alive || mine !== generation) return;
    if (closed(e)) shut();
    else listError.value = errorMessage(e);
  } finally {
    if (alive && mine === generation) loading.value = false;
  }
};

const confirmed = async (confirm: () => Promise<void>) => {
  if (asking.value) return;
  asking.value = true;
  gateError.value = null;
  const mine = generation;
  try {
    await confirm();
    // Closed while the person confirmed. Rust refuses that too, unless the
    // close reached it first: then close it again, as the view is locked.
    if (!alive || mine !== generation) {
      void securityActivityClose().catch(() => {});
      return;
    }
    open.value = true;
    void more();
  } catch (e) {
    if (alive) gateError.value = errorMessage(e);
  } finally {
    if (alive) asking.value = false;
  }
};

const withQuick = () => {
  const q = props.quick;
  if (!q) return;
  // The OS prompt's text (macOS shows "MurmurVault is trying to …").
  void confirmed(() =>
    securityActivityConfirm({ method: "quick", vault: q.vault, prompt: t("view the account’s security activity") }),
  );
};

const withPassphrase = () => {
  const v = chosenVault.value;
  const secret = passphrase.value;
  passphrase.value = "";
  if (!v || !secret) return;
  void confirmed(() =>
    securityActivityConfirm({ method: "passphrase", vault: { kind: v.kind, id: v.id }, passphrase: secret }),
  );
};

const retry = () => {
  listError.value = null;
  void more();
};

const dateFormat = computed(() => new Intl.DateTimeFormat(locale.value, { dateStyle: "medium", timeStyle: "short" }));
const formatDate = (iso: string) => {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : dateFormat.value.format(d);
};

const quickVaultName = computed(() =>
  props.quick ? (props.vaults.find((v) => sameVault(v, props.quick!.vault))?.name ?? "") : "",
);

let unlisten: (() => void) | null = null;
onMounted(async () => {
  const off = await onSecurityActivityClosed(() => {
    if (alive) shut();
  });
  if (alive) unlisten = off;
  else off();
});
onBeforeUnmount(() => {
  alive = false;
  passphrase.value = "";
  unlisten?.();
  void securityActivityClose().catch(() => {});
});
</script>

<template>
  <div class="mx-auto max-w-2xl space-y-4" data-test="security-activity">
    <div class="flex items-center gap-2">
      <Button variant="ghost" size="icon" data-test="activity-back" :title="t('Back')" :aria-label="t('Back')" @click="emit('back')">
        <Icon name="chevron-left" />
      </Button>
      <h1 class="text-lg font-semibold">{{ t("Security activity") }}</h1>
    </div>
    <p class="text-sm text-muted-foreground">
      {{ t("Sign-ins and account changes the server can see. Secret contents never appear here.") }}
    </p>
    <button
      type="button"
      class="text-sm underline"
      data-test="activity-not-you"
      @click="openWeb({ page: 'settingsAuthentication' }).catch(() => {})"
    >
      {{ t("Not you? Review signed-in devices on the web") }}
    </button>

    <!-- The gate -->
    <div v-if="!open" class="space-y-4 rounded-lg border border-border p-4" data-test="activity-locked">
      <div class="flex items-center gap-2">
        <Icon name="shield" :size="20" />
        <p>{{ t("Confirm it is you to see the account’s security activity.") }}</p>
      </div>
      <p v-if="vaults.length === 0 && !quick" class="text-sm text-muted-foreground" data-test="activity-no-method">
        {{ t("Create a vault on the web to confirm it is you.") }}
      </p>
      <Button v-if="quick" data-test="activity-quick" :disabled="asking" @click="withQuick">
        <Icon name="fingerprint" />
        {{ t("Confirm with :method", { method: quick.method }) }}
        <span v-if="quickVaultName" class="text-xs opacity-70">· {{ quickVaultName }}</span>
      </Button>
      <form v-if="vaults.length > 0" class="space-y-2" data-test="activity-passphrase-form" @submit.prevent="withPassphrase">
        <label v-if="vaults.length > 1" class="block text-sm">
          <span class="mb-1 block text-muted-foreground">{{ t("Vault") }}</span>
          <select
            v-model="chosen"
            data-test="activity-vault"
            class="h-9 w-full rounded-md border border-input bg-transparent px-2 text-sm"
            :disabled="asking"
          >
            <option v-for="v in vaults" :key="`${v.kind}:${v.id}`" :value="`${v.kind}:${v.id}`">{{ v.name }}</option>
          </select>
        </label>
        <label class="block text-sm">
          <span class="mb-1 block text-muted-foreground">
            {{ vaults.length > 1 ? t("Passphrase") : t("Passphrase of :vault", { vault: chosenVault?.name ?? "" }) }}
          </span>
          <TextInput v-model="passphrase" type="password" data-test="activity-passphrase" :autofocus="!quick" />
        </label>
        <p class="text-xs text-muted-foreground">{{ t("It is checked on this computer only.") }}</p>
        <Button type="submit" variant="outline" data-test="activity-confirm" :disabled="asking || !passphrase">
          {{ t("Confirm") }}
        </Button>
      </form>
      <p v-if="gateError" class="text-sm text-destructive" role="alert" data-test="activity-gate-error">{{ gateError }}</p>
    </div>

    <!-- The list -->
    <template v-else>
      <div v-if="listError" class="flex items-center gap-3 rounded-md bg-destructive/10 p-3 text-sm text-destructive" data-test="activity-error">
        <span class="flex-1">{{ listError }}</span>
        <Button size="sm" variant="outline" @click="retry">{{ t("Try again") }}</Button>
      </div>
      <ul class="divide-y divide-border rounded-lg border border-border" data-test="activity-list">
        <li v-for="e in events" :key="e.id" class="flex items-start gap-3 px-4 py-3" :data-test="`activity-${e.event}`">
          <span
            class="mt-2 size-1.5 shrink-0 rounded-full"
            :class="isSensitiveEvent(e.event) ? 'bg-warning' : 'bg-muted-foreground/40'"
          />
          <div class="min-w-0 flex-1">
            <div>{{ eventLabel(e.event) }}</div>
            <div class="truncate text-xs text-muted-foreground">{{ eventDetail(e, formatDate) }}</div>
          </div>
        </li>
        <li v-if="!loading && !listError && events.length === 0" class="px-4 py-6 text-muted-foreground" data-test="activity-empty">
          {{ t("No activity yet.") }}
        </li>
      </ul>
      <p v-if="loading" class="text-sm text-muted-foreground">{{ t("Loading…") }}</p>
      <Button v-else-if="nextPage !== null && !listError" variant="outline" size="sm" data-test="activity-more" @click="more">
        {{ t("Load more") }}
      </Button>
    </template>
  </div>
</template>
