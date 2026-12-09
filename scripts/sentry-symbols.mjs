#!/usr/bin/env node
// Checks that Sentry holds a processed debug file with line tables for every
// given debug id (plan Q18). The release jobs run it after
// `sentry-cli debug-files upload`, before anything is published.
//
//   node scripts/sentry-symbols.mjs <debug-id>...
//
// Reads SENTRY_AUTH_TOKEN, SENTRY_URL, SENTRY_ORG and SENTRY_PROJECT.
//
// Why not `sentry-cli debug-files upload --require-all`: it counts only the
// files that the same upload sent and Sentry then processed. A file Sentry
// already has (a job re-run, or a build that comes out byte-identical) isn't
// sent again, so --require-all reports its id as missing (sentry-cli 3.8.2,
// `upload_chunked_objects`). Asking Sentry covers both cases.
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * The API base sentry-cli uses: an org auth token (`sntrys_<payload>_<secret>`)
 * names its own Sentry URL, which wins over SENTRY_URL; other tokens use
 * SENTRY_URL.
 */
export function apiBase(token, fallback) {
  const parts = token.split("_");
  if (parts[0] === "sntrys" && parts.length === 3) {
    try {
      const url = JSON.parse(Buffer.from(parts[1], "base64").toString("utf8")).url;
      if (typeof url === "string" && url) return url.replace(/\/+$/, "");
    } catch {
      // Not a payload we understand: use the configured URL.
    }
  }
  return fallback.replace(/\/+$/, "");
}

/** Debug ids as Sentry compares them: lower case, no `-0` age. */
export function normalizeId(id) {
  return id.trim().toLowerCase().replace(/-0$/, "");
}

/**
 * The file in Sentry's list (GET …/files/dsyms/?debug_id=<id>) that gives
 * line tables for `id`, or null.
 */
export function lineTableFile(files, id) {
  if (!Array.isArray(files)) return null;
  const want = normalizeId(id);
  return (
    files.find(
      (f) => typeof f?.debugId === "string" && normalizeId(f.debugId) === want && f.data?.features?.includes("debug"),
    ) ?? null
  );
}

async function check(ids) {
  const env = (k) => {
    const v = process.env[k];
    if (!v) throw new Error(`${k} is not set`);
    return v;
  };
  const token = env("SENTRY_AUTH_TOKEN");
  const base = apiBase(token, env("SENTRY_URL"));
  const project = `${encodeURIComponent(env("SENTRY_ORG"))}/${encodeURIComponent(env("SENTRY_PROJECT"))}`;

  const missing = [];
  for (const id of ids) {
    const url = `${base}/api/0/projects/${project}/files/dsyms/?debug_id=${encodeURIComponent(id)}`;
    let found = null;
    // A file sentry-cli has just seen processed should be listed at once;
    // the retries only cover a short delay before it shows up.
    for (let attempt = 1; attempt <= 6 && !found; attempt++) {
      if (attempt > 1) await new Promise((r) => setTimeout(r, 10_000));
      const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
      // Never echo the request: the token is in its headers.
      if (!res.ok) throw new Error(`Sentry answered ${res.status} for debug id ${id}`);
      found = lineTableFile(await res.json(), id);
    }
    if (found) console.log(`${id}: ${found.objectName} (${found.cpuName}, ${found.symbolType})`);
    else missing.push(id);
  }
  if (missing.length) throw new Error(`Sentry has no debug file with line tables for: ${missing.join(", ")}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const ids = process.argv.slice(2);
  try {
    if (ids.length === 0) throw new Error("usage: sentry-symbols.mjs <debug-id>...");
    await check(ids);
  } catch (e) {
    console.error(String(e.message ?? e));
    process.exit(1);
  }
}
