<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { needsPermission, noticeMessage } from "../lib/autotype";
import { errorMessage } from "../lib/errors";
import { pickLocale, setLocale, t } from "../lib/i18n";
import {
  type CopyWhat,
  isMac,
  type Notice,
  onPaletteClosed,
  onPaletteOpened,
  type PaletteHit,
  paletteAutotype,
  paletteCopy,
  paletteHide,
  paletteOpenMain,
  paletteResume,
  paletteSearch,
  paletteState,
  type PaletteView,
  type Standing,
  requestAccessibility,
} from "../lib/palette";
import { typeOf } from "../lib/secretTypes";
import { isCommandError, onSessionChanged, sessionStatus } from "../lib/session";
import { useActivity } from "../lib/shell";
import { onKeyringChanged } from "../lib/unlock";
import { onVaultsChanged } from "../lib/vaults";
import Icon from "../ui/Icon.vue";
import PaletteUnlock from "./PaletteUnlock.vue";

/**
 * The palette window (plan Q17): search every unlocked vault, copy from a
 * hit, Enter to auto-type a login. It shows what the main list shows (name,
 * type, vault) and nothing more; values never come here. Everything is
 * dropped when it closes.
 *
 * Auto-type opens it too: as a picker of the logins matching a window (only
 * those are listed), with the window title as the query when none matches,
 * and with a notice when a run could not go on.
 *
 * With nothing unlocked it unlocks in place (`PaletteUnlock`). An auto-type
 * chord pressed then waits in Rust and goes on once a vault unlocks here.
 */

const query = ref("");
const standing = ref<Standing | null>(null);
const hits = ref<PaletteHit[]>([]);
const active = ref(0);
const error = ref<string | null>(null);
/** Shown (between `palette-opened` and `palette-closed`): only then does it search. */
const open = ref(false);
const copying = ref(false);
/** Auto-type's picker: only the matching logins are listed; Enter types into the captured field. */
const picker = ref(false);
/** Auto-type holds the field it was pressed in until a vault is unlocked here. */
const waiting = ref(false);
/** Unlocked here with auto-type waiting: Rust is matching the window (and may type or reopen). */
const resuming = ref(false);
/**
 * An unlock started here is running. The unlock stays mounted until it answers, even when the
 * keyring event's search lands first: its answer is what resumes auto-type.
 */
const unlockBusy = ref(false);
/**
 * This opening may start quick unlock by itself. Settled by its first search answer: the unlock
 * gets it when nothing was unlocked then, never when a vault locks later under an open palette.
 */
let mayPrompt = false;
const promptAt = ref<number | null>(null);
const root = ref<HTMLElement | null>(null);
const notice = ref<Notice | null>(null);
const input = ref<HTMLInputElement | null>(null);
const list = ref<HTMLElement | null>(null);
const mod = isMac() ? "⌘" : "Ctrl+";
let asked = 0;
/** Bumped on every close: a copy answer from an earlier opening is dropped. */
let copies = 0;
/** The newest opening or close seen: older events and state answers are stale. */
let seen = -1;
let alive = true;
const unlisteners: Array<() => void> = [];

const selected = computed(() => hits.value[active.value] ?? null);
/** Nothing unlocked (or auto-type is going on after an unlock): the unlock replaces the search. */
const unlocking = computed(() => standing.value === "locked" || resuming.value || unlockBusy.value);
/** The hits are listed (and the list keys act). */
const listing = computed(() => standing.value === "ready" && !unlocking.value);

const search = async () => {
  if (!open.value) return;
  const mine = ++asked;
  try {
    const found = await paletteSearch(query.value.trim());
    if (!alive || !open.value || mine !== asked) return;
    standing.value = found.standing;
    promptAt.value = mayPrompt && found.standing === "locked" ? seen : null;
    mayPrompt = false;
    // Same order as the main list.
    hits.value = [...found.hits].sort(
      (a, b) => a.item.name.localeCompare(b.item.name) || a.vaultName.localeCompare(b.vaultName),
    );
    active.value = Math.min(active.value, Math.max(hits.value.length - 1, 0));
  } catch (e) {
    if (!alive || !open.value || mine !== asked) return;
    // Nothing from an earlier answer stays listed (or copyable) under this query.
    hits.value = [];
    error.value = errorMessage(e);
  }
};

const setQuery = (q: string) => {
  query.value = q;
  active.value = 0;
  error.value = null;
  void search();
};

const reset = () => {
  // A search still out is dropped; nothing decrypted stays in a hidden window.
  asked++;
  copies++;
  open.value = false;
  query.value = "";
  hits.value = [];
  standing.value = null;
  active.value = 0;
  error.value = null;
  copying.value = false;
  picker.value = false;
  waiting.value = false;
  resuming.value = false;
  unlockBusy.value = false;
  notice.value = null;
  mayPrompt = false;
  promptAt.value = null;
};

// The keys live on the root: focus must stay inside the palette when the unlock leaves.
watch(resuming, (r) => {
  if (r) void nextTick(() => root.value?.focus());
});
watch(unlocking, (u) => {
  if (!u && open.value) void nextTick(() => input.value?.focus());
});

const opened = (view: PaletteView) => {
  // A late event or state answer for an opening already handled (or closed).
  if (view.generation <= seen) return;
  seen = view.generation;
  const q = view.query;
  open.value = true;
  picker.value = view.picker;
  waiting.value = view.waiting === true;
  resuming.value = false;
  notice.value = view.notice;
  mayPrompt = view.autoPrompt === true;
  promptAt.value = null;
  void useAccountLanguage();
  setQuery(q ?? "");
  void nextTick(() => {
    input.value?.focus();
    input.value?.select();
  });
};

// Input here is activity for every unlocked vault, as in the main window.
useActivity();

const useAccountLanguage = async () => {
  const status = await sessionStatus().catch(() => null);
  if (alive) setLocale(pickLocale(status?.me?.locale, navigator.languages));
};

const move = (by: number) => {
  const n = hits.value.length;
  if (n === 0) return;
  active.value = (active.value + by + n) % n;
  void nextTick(() => list.value?.querySelector('[aria-selected="true"]')?.scrollIntoView?.({ block: "nearest" }));
};

// A top entry copies or types only what its reveal (in the main window) opened: Rust says
// `E_TOP_SECRET` otherwise.
const canCopy = (hit: PaletteHit | null, what: CopyWhat) =>
  hit !== null && (what === "secret" || hit.item.type === "login");

const copy = async (what: CopyWhat) => {
  const hit = selected.value;
  if (copying.value || !hit) return;
  if (!canCopy(hit, what)) return;
  const mine = copies;
  copying.value = true;
  error.value = null;
  try {
    // On success Rust closes the palette (`palette-closed` resets it).
    await paletteCopy(hit.vault, hit.item.id, hit.item.revision, hit.unlock, what);
  } catch (e) {
    // Closed meanwhile (the copy was called off), or an answer for an earlier opening.
    if (!alive || mine !== copies || (isCommandError(e) && e.code === "E_SUPERSEDED")) return;
    error.value = errorMessage(e);
  } finally {
    if (alive && mine === copies) copying.value = false;
  }
};

const canType = (hit: PaletteHit | null) => hit !== null && hit.item.type === "login";

const type = async () => {
  const hit = selected.value;
  if (copying.value || !canType(hit) || !hit) return;
  const mine = copies;
  copying.value = true;
  error.value = null;
  try {
    // Rust closes the palette and types; a failure opens it again with a notice.
    await paletteAutotype(hit.vault, hit.item.id, hit.item.revision, hit.unlock);
  } catch (e) {
    if (!alive || mine !== copies || (isCommandError(e) && e.code === "E_SUPERSEDED")) return;
    error.value = errorMessage(e);
  } finally {
    if (alive && mine === copies) copying.value = false;
  }
};

/**
 * A vault unlocked here. Auto-type waiting for it goes on in Rust: it closes the palette and
 * types, or reopens it as a picker or a search (`palette-opened`). Until then the unlock stays
 * on screen, so Enter can't race it on a hit.
 */
const unlocked = async () => {
  const mine = copies;
  // The unlock answered; the resume (if any) holds the screen from here.
  unlockBusy.value = false;
  if (waiting.value) resuming.value = true;
  try {
    await paletteResume(seen);
  } catch {
    // Nothing to go on with: the search below shows what unlocked.
  } finally {
    if (alive && mine === copies) resuming.value = false;
  }
  if (alive && mine === copies) void search();
};

const allowAccessibility = async () => {
  // macOS shows its own prompt, which leads to System Settings.
  await requestAccessibility().catch(() => false);
};

const onKeydown = (e: KeyboardEvent) => {
  const withMod = isMac() ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey;
  if (e.key === "Escape") {
    e.preventDefault();
    void paletteHide();
  } else if (!listing.value) {
    // The unlock's fields and buttons keep their keys (Enter submits the passphrase).
  } else if (
    e.key === "Enter" &&
    !e.isComposing &&
    !withMod &&
    !e.altKey &&
    !e.shiftKey &&
    !(e.target instanceof HTMLButtonElement)
  ) {
    // Enter on a focused button (Open System Settings) presses that button.
    e.preventDefault();
    void type();
  } else if (e.key === "ArrowDown") {
    e.preventDefault();
    move(1);
  } else if (e.key === "ArrowUp") {
    e.preventDefault();
    move(-1);
  } else if (withMod && !e.altKey && !e.shiftKey && (e.key === "c" || e.key === "C") && selected.value) {
    // Never the webview's own copy: it would put the query on a plain clipboard.
    e.preventDefault();
    void copy("secret");
  } else if (withMod && !e.altKey && !e.shiftKey && (e.key === "b" || e.key === "B") && selected.value) {
    e.preventDefault();
    void copy("username");
  }
};

onMounted(async () => {
  const listen = async (p: Promise<() => void>) => {
    const off = await p;
    if (alive) unlisteners.push(off);
    else off();
  };
  await listen(onPaletteOpened(opened));
  await listen(
    onPaletteClosed((generation) => {
      // A close that lost a race with a newer opening leaves that opening alone.
      if (generation < seen) return;
      seen = generation;
      reset();
    }),
  );
  // Locks, unlocks, syncs and sign-outs change what can be found.
  await listen(onKeyringChanged(() => void search()));
  await listen(onVaultsChanged(() => void search()));
  await listen(onSessionChanged(() => void search()));
  // Opened before this page was listening (right after launch): catch up.
  const state = await paletteState().catch(() => null);
  if (alive && state?.open) opened(state);
});
onBeforeUnmount(() => {
  alive = false;
  unlisteners.forEach((off) => off());
});
</script>

<template>
  <div
    ref="root"
    tabindex="-1"
    class="flex h-full flex-col overflow-hidden border border-border bg-background outline-none"
    data-test="palette"
    @keydown="onKeydown"
  >
    <div v-if="!unlocking" class="relative border-b border-border">
      <Icon name="search" class="pointer-events-none absolute top-3.5 left-4 text-muted-foreground" />
      <input
        ref="input"
        :value="query"
        type="text"
        data-test="palette-query"
        autocomplete="off"
        autocapitalize="off"
        spellcheck="false"
        class="h-11 w-full bg-transparent pr-4 pl-11 text-base outline-none placeholder:text-muted-foreground"
        :placeholder="t('Search unlocked vaults')"
        :aria-label="t('Search unlocked vaults')"
        @input="setQuery(($event.target as HTMLInputElement).value)"
      />
    </div>

    <div
      v-if="notice"
      class="space-y-2 border-b border-border bg-muted px-4 py-3"
      role="alert"
      data-test="palette-notice"
    >
      <p>{{ noticeMessage(notice) }}</p>
      <button
        v-if="needsPermission(notice)"
        type="button"
        class="rounded-md border border-border px-3 py-1.5 hover:bg-accent"
        data-test="palette-allow-accessibility"
        @click="allowAccessibility"
      >
        {{ t("Open System Settings") }}
      </button>
    </div>
    <p v-else-if="picker" class="border-b border-border px-4 py-2 text-muted-foreground" data-test="palette-picker">
      {{ t("Several logins match this window. Choose one to type.") }}
    </p>

    <div v-if="standing === 'signedOut'" class="m-auto max-w-80 space-y-3 p-6 text-center">
      <p class="text-muted-foreground" data-test="palette-standing">
        {{ t("Sign in to MurmurVault to search your vaults here.") }}
      </p>
      <button
        type="button"
        class="rounded-md border border-border px-3 py-1.5 hover:bg-accent"
        data-test="palette-open-main"
        @click="paletteOpenMain"
      >
        {{ t("Open MurmurVault") }}
      </button>
    </div>

    <p v-else-if="resuming" class="m-auto p-6 text-center text-muted-foreground" data-test="palette-resuming">
      {{ t("Unlocked. Looking for a login for this window…") }}
    </p>
    <PaletteUnlock
      v-else-if="unlocking"
      :waiting="waiting"
      :prompt-at="promptAt"
      @unlocked="unlocked"
      @busy="(b: boolean) => (unlockBusy = b)"
    />

    <ul
      v-else
      ref="list"
      role="listbox"
      class="min-h-0 flex-1 overflow-y-auto p-2"
      data-test="palette-hits"
      @copy.prevent
      @cut.prevent
    >
      <li
        v-for="(hit, i) in hits"
        :key="`${hit.vault.kind}:${hit.vault.id}:${hit.item.id}`"
        role="option"
        :aria-selected="i === active"
        data-test="palette-hit"
        class="flex cursor-default items-center gap-3 rounded-md px-3 py-2"
        :class="i === active ? 'bg-accent' : ''"
        @mousemove="active = i"
        @mousedown.prevent="active = i"
      >
        <Icon :name="typeOf(hit.item.type).icon" class="text-muted-foreground" />
        <span class="min-w-0 flex-1">
          <span class="block truncate">{{ hit.item.name }}</span>
          <span class="block truncate text-xs text-muted-foreground">
            {{ typeOf(hit.item.type).label() }} · {{ hit.vaultName }}
          </span>
        </span>
        <span v-if="hit.item.tier === 'top'" class="rounded bg-info-surface px-1.5 text-xs text-info">top</span>
      </li>
      <li
        v-if="standing === 'ready' && hits.length === 0"
        class="p-6 text-center text-muted-foreground"
        data-test="palette-empty"
      >
        {{ t("Nothing matches.") }}
      </li>
    </ul>

    <p v-if="error" class="px-4 pb-2 text-destructive" role="alert" data-test="palette-error">{{ error }}</p>

    <footer class="flex gap-4 border-t border-border px-4 py-2 text-xs text-muted-foreground">
      <span v-if="canType(selected)" data-test="hint-type">
        <kbd class="font-mono">↵</kbd> {{ t("Auto-type") }}
      </span>
      <span v-if="canCopy(selected, 'secret')" data-test="hint-copy">
        <kbd class="font-mono">{{ mod }}C</kbd>
        {{ selected?.item.type === "login" ? t("Copy password") : t("Copy") }}
      </span>
      <span v-if="canCopy(selected, 'username')" data-test="hint-username">
        <kbd class="font-mono">{{ mod }}B</kbd> {{ t("Copy username") }}
      </span>
      <span class="ml-auto"><kbd class="font-mono">Esc</kbd> {{ t("Close") }}</span>
    </footer>
  </div>
</template>
