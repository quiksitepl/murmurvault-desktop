<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from "vue";
import {
  isCommandError,
  newerStatus,
  onSessionChanged,
  sessionRefresh,
  sessionStatus,
  type SessionStatus,
  signIn,
  signInCancel,
  signOut,
} from "../lib/session";

// M1 debug card: drives the real browser sign-in against this build's
// server until the vault UI replaces it.
const status = ref<SessionStatus | null>(null);
const error = ref<string | null>(null);
let unlisten: (() => void) | null = null;
const apply = (s: SessionStatus) =>
  (status.value = newerStatus(status.value, s));

const act = async (fn: () => Promise<SessionStatus | void>) => {
  error.value = null;
  try {
    const s = await fn();
    if (s) apply(s);
  } catch (e) {
    error.value = isCommandError(e)
      ? `${e.code}${e.status ? ` (HTTP ${e.status})` : ""}`
      : String(e);
  }
};

onMounted(async () => {
  unlisten = await onSessionChanged(apply);
  await act(sessionStatus);
});
onBeforeUnmount(() => unlisten?.());
</script>

<template>
  <section class="card" data-test="session-card">
    <h2>Account</h2>
    <dl v-if="status" class="grid grid-cols-[12rem_1fr] gap-x-4 gap-y-1">
      <dt>Server</dt>
      <dd class="font-mono">{{ status.server }}</dd>
      <dt>Session</dt>
      <dd data-test="session-state">
        {{
          status.state === "signedIn"
            ? "signed in"
            : status.signingIn
              ? "waiting for the browser…"
              : "signed out"
        }}
      </dd>
      <template v-if="status.me">
        <dt>Account</dt>
        <dd>{{ status.me.name }} · {{ status.me.email }}</dd>
      </template>
      <template v-if="status.signedOutReason">
        <dt>Last sign-out</dt>
        <dd data-test="signed-out-reason">{{ status.signedOutReason }}</dd>
      </template>
      <template v-if="status.frozenUntil !== null">
        <dt>Account</dt>
        <dd class="text-amber-400">
          scheduled for deletion {{ status.frozenUntil }}
        </dd>
      </template>
      <template v-if="status.wipePending">
        <dt>Local data</dt>
        <dd class="text-red-400" data-test="wipe-pending">
          not fully deleted from this device — sign in again to retry; if this
          stays, revoke this device on the web (Settings → Devices)
        </dd>
      </template>
      <template v-if="status.upgradeRequired">
        <dt>Version</dt>
        <dd class="text-red-400">update required</dd>
      </template>
    </dl>
    <p v-if="error" class="mt-2 text-red-400" data-test="session-error">
      {{ error }}
    </p>
    <div class="mt-3 flex flex-wrap gap-2">
      <template v-if="status?.state !== 'signedIn'">
        <button data-test="sign-in" @click="act(() => signIn())">
          Sign in with browser
        </button>
        <button v-if="status?.signingIn" @click="act(signInCancel)">
          Cancel
        </button>
      </template>
      <template v-else>
        <button @click="act(sessionRefresh)">Refresh</button>
        <button data-test="sign-out" @click="act(signOut)">Sign out</button>
      </template>
    </div>
  </section>
</template>
