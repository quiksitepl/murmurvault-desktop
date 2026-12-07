<script setup lang="ts">
// The web's shadcn-vue input, as plain classes.
const model = defineModel<string>({ default: "" });
defineProps<{ type?: string; placeholder?: string; autofocus?: boolean }>();
</script>

<template>
  <input
    v-model="model"
    :type="type ?? 'text'"
    :placeholder="placeholder"
    :autofocus="autofocus"
    autocomplete="off"
    autocapitalize="off"
    spellcheck="false"
    class="h-9 w-full min-w-0 rounded-md border border-input bg-transparent px-3 py-1 text-sm transition-colors outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/30 disabled:opacity-50"
  />
</template>
