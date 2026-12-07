<script setup lang="ts">
import { computed } from "vue";

// The web's shadcn-vue button variants, as plain classes.
const props = withDefaults(
  defineProps<{
    variant?: "default" | "secondary" | "outline" | "ghost" | "destructive";
    size?: "default" | "sm" | "icon";
    type?: "button" | "submit";
    disabled?: boolean;
  }>(),
  { variant: "default", size: "default", type: "button", disabled: false },
);

const VARIANTS = {
  default: "bg-primary text-primary-foreground hover:bg-primary/90",
  secondary: "bg-secondary text-secondary-foreground hover:bg-secondary/80",
  outline: "border border-border bg-background hover:bg-accent hover:text-accent-foreground",
  ghost: "hover:bg-accent hover:text-accent-foreground",
  destructive: "bg-destructive text-white hover:bg-destructive/90",
};
const SIZES = { default: "h-9 px-4 py-2", sm: "h-8 gap-1.5 px-3", icon: "size-8" };

const classes = computed(() => [
  "inline-flex shrink-0 items-center justify-center gap-2 rounded-md text-sm font-medium whitespace-nowrap transition-colors",
  "focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none disabled:pointer-events-none disabled:opacity-50",
  VARIANTS[props.variant],
  SIZES[props.size],
]);
</script>

<template>
  <button :type="type" :disabled="disabled" :class="classes"><slot /></button>
</template>
