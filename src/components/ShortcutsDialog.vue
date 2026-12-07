<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from "vue";
import { errorMessage } from "../lib/errors";
import { t } from "../lib/i18n";
import { isCommandError } from "../lib/session";
import {
  type Action,
  type Binding,
  chordOf,
  onShortcutsChanged,
  type ShortcutsView,
  shortcutsGet,
  shortcutsReset,
  shortcutsSet,
} from "../lib/shortcuts";
import Button from "../ui/Button.vue";

/**
 * Shortcut settings (plan Q9): every binding with a way to record a new
 * chord. Rust checks each chord (no characters, no clashes, the OS takes
 * it) and keeps the old one when it refuses.
 */

const emit = defineEmits<{ close: [] }>();

const view = ref<ShortcutsView | null>(null);
const recording = ref<Action | null>(null);
const error = ref<{ action: Action | null; text: string; note?: boolean } | null>(null);
const dialog = ref<HTMLElement | null>(null);
let alive = true;
let off: (() => void) | null = null;

const names = (): Record<Action, string> => ({
  autotype: t("Auto-type"),
  palette: t("Search palette"),
  copyUsername: t("Copy username"),
  copyPassword: t("Copy password"),
  typeSelected: t("Auto-type the selected entry into the previous window"),
  openUrl: t("Open URL"),
  copyUrl: t("Copy URL"),
  find: t("Search"),
  lock: t("Lock vault"),
});

const globals = computed(() => view.value?.bindings.filter((b) => b.global) ?? []);
const inApp = computed(() => view.value?.bindings.filter((b) => !b.global) ?? []);
const modifier = computed(() => (view.value?.os === "macos" ? "⌘" : "Ctrl"));

const refusal = (e: unknown) => {
  switch (isCommandError(e) ? e.code : null) {
    case "E_SHORTCUT_ALTGR":
      return t("Ctrl+Alt is AltGr on Windows and types letters such as ą, ł or €. Choose another combination.");
    case "E_SHORTCUT_OPTION":
      return t("Option alone types characters on a Mac. Add ⌘ or ⌃.");
    case "E_SHORTCUT_MODIFIER":
      return t("This shortcut needs :modifier.", { modifier: modifier.value });
    case "E_SHORTCUT_RESERVED":
      return t("The system uses this shortcut. Choose another one.");
    case "E_SHORTCUT_IN_USE":
      return t("Another MurmurVault action already uses this shortcut.");
    case "E_SHORTCUT_TAKEN":
      return t("Another app or the system already uses this shortcut. Choose another one.");
    case "E_SHORTCUT_INVALID":
      return t("That key can't be used in a shortcut.");
    case "E_SHORTCUT_EDITING":
      return t("This key moves or deletes text in the search field. Choose another one.");
    case "E_SHORTCUT_SAVE":
      return t("Could not save the shortcuts on this computer. Nothing changed.");
    default:
      return errorMessage(e) ?? "";
  }
};

const record = (b: Binding) => {
  error.value = null;
  recording.value = b.action;
};

const onKeydown = async (e: KeyboardEvent) => {
  if (e.key === "Escape") {
    e.preventDefault();
    if (recording.value) recording.value = null;
    else emit("close");
    return;
  }
  const action = recording.value;
  if (!action) {
    // The dialog is modal: no in-app shortcut acts behind it.
    if (e.metaKey || e.ctrlKey) e.stopPropagation();
    return;
  }
  // Every key goes to the recorder, never to the page.
  e.preventDefault();
  e.stopPropagation();
  const chord = chordOf(e);
  // A modifier on its own: wait for the key.
  if (!chord) return;
  recording.value = null;
  try {
    const answer = await shortcutsSet(action, chord);
    if (alive) view.value = answer;
  } catch (err) {
    if (alive) error.value = { action, text: refusal(err) };
  }
};

const reset = async () => {
  error.value = null;
  recording.value = null;
  try {
    const answer = await shortcutsReset();
    if (!alive) return;
    view.value = answer;
    // The OS refused a default, so the working custom chord stayed.
    const kept = answer.bindings.find((b) => b.global && b.registered && !b.isDefault);
    if (kept)
      error.value = {
        action: kept.action,
        text: t("The default is used by another app or the system, so this shortcut was kept."),
        note: true,
      };
  } catch (err) {
    if (alive) error.value = { action: null, text: refusal(err) };
  }
};

// Modal: nothing behind the dialog takes focus or clicks (Tab included).
// Focus goes back to whatever opened it.
let background: HTMLElement | null = null;
let opener: HTMLElement | null = null;

onMounted(async () => {
  opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  background = document.getElementById("app");
  if (background?.inert) background = null;
  if (background) background.inert = true;
  window.addEventListener("keydown", onKeydown, true);
  void nextTick(() => dialog.value?.focus());
  const stop = await onShortcutsChanged((v) => (view.value = v)).catch(() => null);
  if (!alive) return stop?.();
  off = stop;
  const loaded = await shortcutsGet().catch((e) => {
    if (alive) error.value = { action: null, text: refusal(e) };
    return null;
  });
  if (alive && loaded) view.value = loaded;
});
onBeforeUnmount(() => {
  alive = false;
  if (background) background.inert = false;
  opener?.focus();
  window.removeEventListener("keydown", onKeydown, true);
  off?.();
});
</script>

<template>
  <Teleport to="body">
    <div class="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-6" @click.self="emit('close')">
      <section
        ref="dialog"
        role="dialog"
        aria-modal="true"
        :aria-label="t('Keyboard shortcuts')"
        tabindex="-1"
        class="max-h-full w-full max-w-xl overflow-y-auto rounded-lg border border-border bg-background p-6 outline-none"
        data-test="shortcuts"
      >
        <h2 class="text-lg font-semibold">{{ t("Keyboard shortcuts") }}</h2>

        <template v-for="group in [
          { key: 'global', title: t('In every app'), rows: globals },
          { key: 'app', title: t('In MurmurVault'), rows: inApp },
        ]" :key="group.key">
          <h3 class="mt-6 text-xs font-medium tracking-label text-muted-foreground uppercase">{{ group.title }}</h3>
          <ul class="mt-2 divide-y divide-border">
            <li
              v-for="b in group.rows"
              :key="b.action"
              class="flex items-center gap-3 py-2"
              :data-test="`shortcut-${b.action}`"
            >
              <span class="min-w-0 flex-1">
                <span class="block">{{ names()[b.action] }}</span>
                <span v-if="b.global && !b.registered" class="block text-xs text-warning" data-test="not-registered">
                  {{ t("Not active: another app or the system uses it.") }}
                </span>
                <span
                  v-if="error && error.action === b.action"
                  class="block text-xs"
                  :class="error.note ? 'text-muted-foreground' : 'text-destructive'"
                  :role="error.note ? 'status' : 'alert'"
                  data-test="shortcut-error"
                  >{{ error.text }}</span
                >
              </span>
              <kbd
                class="rounded border border-border px-2 py-0.5 font-mono text-sm"
                :class="recording === b.action ? 'text-muted-foreground' : ''"
                data-test="chord"
                >{{ recording === b.action ? t("Press keys…") : b.label }}</kbd
              >
              <Button variant="outline" size="sm" :data-test="`change-${b.action}`" @click="record(b)">
                {{ t("Change") }}
              </Button>
            </li>
          </ul>
        </template>

        <p v-if="error && error.action === null" class="mt-4 text-destructive" role="alert">{{ error.text }}</p>

        <div class="mt-6 flex justify-between">
          <Button variant="ghost" size="sm" data-test="shortcuts-reset" @click="reset">
            {{ t("Reset to defaults") }}
          </Button>
          <Button size="sm" data-test="shortcuts-close" @click="emit('close')">{{ t("Done") }}</Button>
        </div>
      </section>
    </div>
  </Teleport>
</template>
