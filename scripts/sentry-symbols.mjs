#!/usr/bin/env node
// Checks that Sentry holds a processed debug file with debug information
// (the line tables) for every given debug id (plan Q18). The release jobs
// run it after `sentry-cli debug-files upload`, before anything is
// published.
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

/** Debug ids as Sentry stores them: lower case, no `-0` age. */
export function normalizeId(id) {
  return id.trim().toLowerCase().replace(/-0$/, "");
}

/**
 * The debug files list for one id. Sentry matches `debug_id` exactly as given
 * (unlike `query`), so it must already be in the stored form: dwarfdump
 * prints UUIDs in upper case.
 */
export function lookupUrl(base, org, project, id) {
  return `${base}/api/0/projects/${encodeURIComponent(org)}/${encodeURIComponent(project)}/files/dsyms/?debug_id=${encodeURIComponent(normalizeId(id))}`;
}

/**
 * The file in Sentry's list (GET …/files/dsyms/?debug_id=<id>) with debug
 * information for `id`, or null. An exe with only unwind information
 * doesn't count.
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
  const org = env("SENTRY_ORG");
  const project = env("SENTRY_PROJECT");

  const missing = [];
  for (const id of ids) {
    const url = lookupUrl(base, org, project, id);
    let found = null;
    // A file sentry-cli has just seen processed should be listed at once.
    // The retries cover a short delay before it shows up, network errors
    // and timeouts, 429 and 5xx answers, and a body that isn't JSON; any
    // other answer fails at once.
    for (let attempt = 1; attempt <= 6 && !found; attempt++) {
      if (attempt > 1) await new Promise((r) => setTimeout(r, 10_000));
      let res;
      try {
        res = await fetch(url, {
          headers: { Authorization: `Bearer ${token}` },
          signal: AbortSignal.timeout(30_000),
        });
      } catch (e) {
        // Never echo the request: the token is in its headers.
        console.error(`Sentry request for ${id} failed (${e?.cause?.code ?? e?.name ?? "error"}), attempt ${attempt}`);
        if (attempt === 6) throw new Error(`Sentry could not be reached for debug id ${id}`);
        continue;
      }
      if (res.status === 429 || res.status >= 500) {
        console.error(`Sentry answered ${res.status} for ${id}, attempt ${attempt}`);
        if (attempt === 6) throw new Error(`Sentry answered ${res.status} for debug id ${id}`);
        continue;
      }
      if (!res.ok) throw new Error(`Sentry answered ${res.status} for debug id ${id}`);
      let files;
      try {
        files = await res.json();
      } catch (e) {
        // A proxy or maintenance page instead of the API's JSON.
        console.error(`Sentry's answer for ${id} wasn't JSON (${e?.name ?? "error"}), attempt ${attempt}`);
        if (attempt === 6) throw new Error(`Sentry's answer for debug id ${id} wasn't JSON`);
        continue;
      }
      found = lineTableFile(files, id);
    }
    if (found) console.log(`${id}: ${found.objectName} (${found.cpuName}, ${found.symbolType})`);
    else missing.push(id);
  }
  if (missing.length) throw new Error(`Sentry has no debug file with debug information for: ${missing.join(", ")}`);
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
