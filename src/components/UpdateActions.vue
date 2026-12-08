<script setup lang="ts">
import { computed, ref } from "vue";
import { errorMessage } from "../lib/errors";
import { t } from "../lib/i18n";
import { checkUpdate, installUpdate, openStore, updates } from "../lib/updates";
import Button from "../ui/Button.vue";
import Icon from "../ui/Icon.vue";

/**
 * What the person can do about updates on this build (plan Q8): check and install in place (macOS),
 * open the Store page (Windows). Used in Settings, the update notice and the 426 notice.
 */
const props = withDefaults(defineProps<{ size?: "default" | "sm" }>(), { size: "sm" });

const error = ref<string | null>(null);
/** A check this view started found nothing newer. */
const upToDate = ref(false);
const channel = computed(() => updates.value?.channel ?? "none");
const busy = computed(() => !!updates.value?.checking || !!updates.value?.installing);

const run = async (fn: () => Promise<unknown>) => {
  error.value = null;
  upToDate.value = false;
  try {
    await fn();
  } catch (e) {
    error.value = errorMessage(e);
  }
};
const check = () =>
  run(async () => {
    // The shared status follows Rust's event; this only decides what to say here.
    const s = await checkUpdate();
    upToDate.value = !s.checking && s.available === null;
  });
const install = () => run(installUpdate);
const store = () => run(openStore);
</script>

<template>
  <div v-if="channel !== 'none'" class="space-y-2" data-test="update-actions">
    <div class="flex flex-wrap items-center gap-2">
      <template v-if="channel === 'github'">
        <Button
          v-if="updates?.available"
          :size="props.size"
          data-test="update-install"
          :disabled="busy"
          @click="install"
        >
          <Icon name="refresh" />
          {{ updates.installing ? t("Installing…") : t("Install and restart") }}
        </Button>
        <Button v-else variant="outline" :size="props.size" data-test="update-check" :disabled="busy" @click="check">
          <Icon name="refresh" />
          {{ updates?.checking ? t("Checking…") : t("Check for updates") }}
        </Button>
      </template>
      <Button v-else variant="outline" :size="props.size" data-test="update-store" @click="store">
        <Icon name="external" />
        {{ t("Open Microsoft Store") }}
      </Button>
    </div>
    <p v-if="channel === 'github' && updates?.available" class="text-xs text-muted-foreground">
      {{ t("Unlocked vaults lock when MurmurVault restarts.") }}
    </p>
    <p v-if="upToDate && !updates?.available" class="text-xs text-muted-foreground" data-test="update-latest">
      {{ t("You have the latest version.") }}
    </p>
    <p v-if="error" class="text-xs text-destructive" role="alert" data-test="update-error">{{ error }}</p>
  </div>
</template>
