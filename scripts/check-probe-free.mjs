#!/usr/bin/env node
// Checks which feature set a MurmurVault binary was built with, from the
// marker string the app compiles in (src-tauri/src/commands.rs,
// PROBE_IPC_MARKER). Exactly one marker must be present.
//
//   node scripts/check-probe-free.mjs <exe>                 # Store/release: must be probe-free
//   node scripts/check-probe-free.mjs <exe> --expect-probe  # CI self-test on a probe build
//
// Exit 0 when the binary matches the expectation, 1 otherwise.
import { readFileSync } from "node:fs";

const [file, flag] = process.argv.slice(2);
if (!file || (flag && flag !== "--expect-probe")) {
  console.error("usage: check-probe-free.mjs <exe> [--expect-probe]");
  process.exit(2);
}
const bytes = readFileSync(file);
const probe = bytes.includes("MURMURVAULT_PROBE_IPC=enabled");
const none = bytes.includes("MURMURVAULT_PROBE_IPC=none");
const want = flag === "--expect-probe" ? "probe" : "probe-free";
let found = "unknown (no marker: not a MurmurVault build, or the marker was stripped)";
if (probe && none) found = "ambiguous (both markers)";
else if (probe) found = "probe";
else if (none) found = "probe-free";
console.log(`${file}: ${found}; expected ${want}`);
process.exit(found === want ? 0 : 1);
