<script setup lang="ts">
import { onBeforeUnmount, onMounted, reactive, ref } from "vue";
import {
  autotypeAfterDelay,
  copySensitive,
  cryptoSelftest,
  helloSignProbe,
  type LogEntry,
  parseCredentialIds,
  probeStatus,
  type ProbeStatus,
  reportBlob,
  requestAccessibility,
  checkUpdate,
  installUpdate,
  secureEnclaveDelete,
  secureEnclaveProbe,
  setAutotypeText,
  setCaptureExclusion,
  subscribe,
  validateChord,
  webauthnInfo,
  webauthnPrfProbe,
} from "../lib/probe";

// Debug builds only: the M0 platform probes (plan §1 M0), reached from the
// sidebar. Release builds have no probe commands (`probe` feature).
const emit = defineEmits<{ close: [] }>();
const status = ref<ProbeStatus | null>(null);
const log = ref<LogEntry[]>([]);
const results = reactive<Record<string, unknown>>({});
const testText = ref("ząb€Łódź!");
const chordInput = ref("Ctrl+Alt+A");
const captureExcluded = ref(false);
const rpId = ref("staging.murmurvault.com");
const prfSalt = ref("");
const credentialIds = ref("");
const helloKey = ref("murmurvault-m0-probe");
const helloChallenge = ref("murmurvault.m0.hello.v1");
const seKey = ref("m0-probe");
let unlisten: (() => void) | null = null;

const isWindows = () => status.value?.os === "windows";
const isProbe = () => status.value?.probe_build === true;
const isMac = () => status.value?.os === "macos";

const run = async (key: string, fn: () => Promise<unknown>) => {
  try {
    results[key] = await fn();
  } catch (e) {
    results[key] = { ok: false, error: String(e) };
  }
};

const refresh = async () => {
  status.value = await probeStatus();
};

onMounted(async () => {
  unlisten = await subscribe((entry) => {
    log.value.unshift(entry);
    results[`event_${entry.kind}_${log.value.length}`] = entry;
  });
  await refresh();
  await run("crypto_selftest", cryptoSelftest);
});
onBeforeUnmount(() => unlisten?.());

const saveText = () => run("set_autotype_text", () => setAutotypeText(testText.value).then(() => ({ ok: true })));
const typeLater = () =>
  run("autotype_after_delay", () => autotypeAfterDelay(4000).then(() => ({ ok: true, note: "typing in 4 s" })));
const checkChord = () => run(`chord ${chordInput.value}`, () => validateChord(chordInput.value));
const toggleCapture = () =>
  run("capture_exclusion", async () => {
    const r = await setCaptureExclusion(!captureExcluded.value);
    if (r.ok) captureExcluded.value = !captureExcluded.value;
    return r;
  });
const copyTest = () => run("copy_sensitive", () => copySensitive(testText.value, 30));
const prf = () =>
  run("webauthn_prf", () => webauthnPrfProbe(rpId.value, prfSalt.value, parseCredentialIds(credentialIds.value)));
const hello = () =>
  run(`hello_${new Date().toISOString()}`, () => helloSignProbe(helloKey.value, helloChallenge.value));
const seProbe = () => run(`secure_enclave_${new Date().toISOString()}`, () => secureEnclaveProbe(seKey.value));
const copyReport = async () => {
  await copySensitive(reportBlob(status.value, results), 0);
};
</script>

<template>
  <main class="mx-auto h-full max-w-4xl space-y-6 overflow-y-auto p-6 text-sm">
    <header class="flex items-baseline justify-between">
      <h1 class="text-xl font-semibold">
        <button class="mr-2" data-test="probe-close" @click="emit('close')">←</button>MurmurVault — M0 probe
      </h1>
      <span v-if="status" class="font-mono text-xs opacity-70">
        {{ status.identifier }} {{ status.app_version }} · {{ status.os }}/{{ status.arch }}
        <template v-if="status.debug_build"> · debug</template>
        <template v-if="status.probe_build"> · probe</template>
      </span>
    </header>

    <section class="card">
      <h2>Environment</h2>
      <dl v-if="status" class="grid grid-cols-[12rem_1fr] gap-x-4 gap-y-1">
        <dt>Accessibility / input</dt>
        <dd data-test="permitted">{{ status.autotype.permitted ? "granted" : "NOT granted" }}</dd>
        <dt>Secure Input (macOS)</dt>
        <dd>{{ status.autotype.secure_input ? `ON (pid ${status.autotype.secure_input_pid ?? "?"})` : "off" }}</dd>
        <dt>Integrity level (Windows)</dt>
        <dd>{{ status.autotype.integrity_level?.toString(16) ?? "—" }}</dd>
        <dt>Updater plugin</dt>
        <dd>{{ status.updater ? "initialised (GitHub Releases feed)" : "off (Store updates)" }}</dd>
      </dl>
      <div class="mt-3 flex flex-wrap gap-2">
        <button @click="refresh">Refresh</button>
        <button v-if="isMac()" @click="run('accessibility', requestAccessibility)">Request Accessibility</button>
        <button @click="run('crypto_selftest', cryptoSelftest)">Crypto self-test</button>
      </div>
    </section>

    <section v-if="status?.updater" class="card">
      <h2>Updates</h2>
      <p class="opacity-70">
        Installed version {{ status.app_version }}. The feed is signed with the release minisign key.
      </p>
      <div class="mt-2 flex gap-2">
        <!-- Release builds only: probe builds are .dev and answer E_UPDATE_UNSUPPORTED. -->
        <button @click="run('check_update', checkUpdate)">Check for update</button>
        <button @click="run('install_update', installUpdate)">Install update and relaunch</button>
      </div>
    </section>

    <section class="card">
      <h2>Global hotkeys</h2>
      <ul v-if="status" class="space-y-1">
        <li v-for="h in status.hotkeys" :key="h.action" :data-test="`hotkey-${h.action}`">
          <span class="font-mono">{{ h.label }}</span> ({{ h.action }}):
          <strong :class="h.registered ? 'text-emerald-400' : 'text-red-400'">
            {{ h.registered ? "registered" : "FAILED" }}
          </strong>
          <span v-if="h.error" class="opacity-70"> — {{ h.error }}</span>
        </li>
      </ul>
      <div class="mt-3 flex gap-2">
        <input v-model="chordInput" class="field w-48" aria-label="Chord to validate" />
        <button @click="checkChord">Validate chord</button>
      </div>
    </section>

    <p v-if="status && !isProbe()" class="card" data-test="no-probe">
      This build has no probe commands (release). Use <code>npm run build:debug</code> for the M0 probes.
    </p>

    <section v-if="isProbe()" class="card">
      <h2>Auto-type</h2>
      <p class="opacity-70">
        Focus another app's text field and press the auto-type hotkey, or click "Type in 4 s" and switch to it. Typing
        stops if the app, window or field changes, a modifier goes down, or (macOS) Secure Input turns on. One run at a
        time: a second request gets <code>BUSY</code>.
      </p>
      <div class="mt-2 flex gap-2">
        <input v-model="testText" class="field w-64" aria-label="Auto-type test text" />
        <button @click="saveText">Use this text</button>
        <button @click="typeLater">Type in 4 s</button>
      </div>
    </section>

    <section v-if="isProbe()" class="card">
      <h2>Clipboard + capture</h2>
      <div class="flex flex-wrap gap-2">
        <button @click="copyTest">Copy test text as sensitive (clears in 30 s)</button>
        <button @click="toggleCapture">
          {{ captureExcluded ? "Allow" : "Exclude" }} window from capture{{ isMac() ? " (best effort)" : "" }}
        </button>
      </div>
    </section>

    <section v-if="(isWindows() || isMac()) && isProbe()" class="card">
      <h2>{{ isMac() ? "macOS: passkey PRF (ASAuthorization)" : "Windows: WebAuthn PRF" }}</h2>
      <div class="grid grid-cols-[10rem_1fr] items-center gap-2">
        <label for="rp">rpId</label><input id="rp" v-model="rpId" class="field" />
        <label for="salt">PRF salt (base64url)</label><input id="salt" v-model="prfSalt" class="field" />
        <label for="creds">Credential ids</label>
        <textarea id="creds" v-model="credentialIds" class="field h-16" placeholder="empty = any discoverable" />
      </div>
      <div class="mt-3 flex gap-2">
        <button @click="run('webauthn_info', webauthnInfo)">webauthn.dll info</button>
        <button @click="prf">{{ isMac() ? "Run PRF assertion" : "Run PRF assertion (2 taps)" }}</button>
      </div>
      <template v-if="isMac()">
        <h2 class="mt-5">Secure Enclave quick unlock (Touch ID)</h2>
        <div class="grid grid-cols-[10rem_1fr] items-center gap-2">
          <label for="sek">Key name</label><input id="sek" v-model="seKey" class="field" />
        </div>
        <div class="mt-3 flex gap-2">
          <button @click="seProbe">Derive with Secure Enclave</button>
          <button @click="run('secure_enclave_delete', () => secureEnclaveDelete(seKey))">Delete probe key</button>
        </div>
      </template>
      <template v-else>
        <h2 class="mt-5">Windows Hello signature determinism</h2>
        <div class="grid grid-cols-[10rem_1fr] items-center gap-2">
          <label for="hk">Key name</label><input id="hk" v-model="helloKey" class="field" />
          <label for="hc">Challenge</label><input id="hc" v-model="helloChallenge" class="field" />
        </div>
        <button class="mt-3" @click="hello">Sign challenge with Hello</button>
      </template>
    </section>

    <section class="card">
      <div class="flex items-center justify-between">
        <h2>Results</h2>
        <button v-if="isProbe()" @click="copyReport">Copy all as JSON</button>
      </div>
      <pre class="mt-2 max-h-96 overflow-auto rounded bg-black/40 p-3 font-mono text-xs" data-test="results">{{
        JSON.stringify(results, null, 2)
      }}</pre>
    </section>
  </main>
</template>
