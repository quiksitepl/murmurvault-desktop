#!/usr/bin/env node
// Stages one architecture's MSIX folder for `winapp pack` (plan Q4, §5).
//
//   node scripts/msix.mjs stage --exe <murmurvault-desktop.exe> --arch x64|arm64 \
//     --version <X.Y.Z[-pre]> --out <dir>
//   node scripts/msix.mjs store-check --version <v>      prints why v can't go to the Store, or nothing
//   node scripts/msix.mjs check-bundle --bundle <file> --version <v>   (Windows)
//
// The folder gets the exe, msix/Assets and a Package.appxmanifest with the
// package version and architecture filled in. Before anything is copied it
// checks that:
// - the exe is probe-free (scripts/check-probe-free.mjs; probe builds must
//   never reach the Store);
// - the exe's PE header is the requested architecture (winapp reads the
//   bundle slice's architecture from it);
// - the manifest identity is exactly the Partner Center reservation, or the
//   Store rejects the upload.
// check-bundle then reads the packed bundle's AppxBundleManifest.xml and
// checks the same identity, the version and both architectures again.
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

/** Partner Center reservation (plan §5). Public values, not secrets. */
export const IDENTITY = {
  name: "PatrykImioa.MurmurVault",
  publisher: "CN=D5920F43-B9F3-441C-96C8-9AC6A051130F",
  publisherDisplayName: "Patryk Imioła",
};

export const ARCHES = ["x64", "arm64"];

/** PE machine types (IMAGE_FILE_MACHINE_*). */
const MACHINE = { x64: 0x8664, arm64: 0xaa64 };

/**
 * MSIX version for an app version: X.Y.Z (and X.Y.Z-anything) → X.Y.Z.0. The Store requires the
 * fourth part to be 0. A pre-release maps to the same number as its stable release, so pre-release
 * packages are for sideload tests only, never for the Store (storeBlocker).
 */
export function msixVersion(version) {
  const m = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?$/.exec(version);
  if (!m) throw new Error(`not a version: ${version}`);
  const parts = m.slice(1, 4).map(Number);
  if (parts.some((p) => p > 65535)) throw new Error(`MSIX version parts must be at most 65535: ${version}`);
  if (parts[0] === 0 && parts[1] === 0 && parts[2] === 0) throw new Error("0.0.0 is not a release version");
  return `${parts.join(".")}.0`;
}

/**
 * Why the bundle for this app version must not go to the Store, or null when it may. Microsoft's
 * package requirements: the first part of the version can't be 0, the last must be 0.
 */
export function storeBlocker(version) {
  const v = msixVersion(version);
  if (version.includes("-")) {
    return `${version} is a pre-release. Its MSIX version ${v} is the same as its stable release's, which the Store would then refuse.`;
  }
  if (v.startsWith("0.")) {
    return `The Store refuses MSIX versions that start with 0 (${v}). The first Store release must be 1.0.0 or later.`;
  }
  return null;
}

const uncommented = (xml) => xml.replace(/<!--[\s\S]*?-->/g, "");
const attrOf = (tag, name) => new RegExp(`\\b${name}="([^"]*)"`).exec(tag)?.[1];
const attr = (xml, element, name) => {
  const el = new RegExp(`<${element}\\b[^>]*>`).exec(uncommented(xml))?.[0];
  return el ? attrOf(el, name) : undefined;
};
const element = (xml, name) => new RegExp(`<${name}>([^<]*)</${name}>`).exec(uncommented(xml))?.[1];

/** The manifest template with this package's version and architecture; throws on a wrong identity. */
export function renderManifest(template, { version, arch }) {
  if (!ARCHES.includes(arch)) throw new Error(`unknown architecture: ${arch}`);
  const name = attr(template, "Identity", "Name");
  const publisher = attr(template, "Identity", "Publisher");
  const display = element(template, "PublisherDisplayName");
  if (name !== IDENTITY.name) throw new Error(`Identity Name is ${name}, Partner Center has ${IDENTITY.name}`);
  if (publisher !== IDENTITY.publisher) {
    throw new Error(`Identity Publisher is ${publisher}, Partner Center has ${IDENTITY.publisher}`);
  }
  if (display !== IDENTITY.publisherDisplayName) {
    throw new Error(`PublisherDisplayName is ${display}, Partner Center has ${IDENTITY.publisherDisplayName}`);
  }
  const identity = /<Identity\b[^>]*>/.exec(uncommented(template))[0];
  for (const a of ["Version", "ProcessorArchitecture"]) {
    if (attrOf(identity, a) === undefined) throw new Error(`the manifest's Identity has no ${a} to fill in`);
  }
  const filled = identity
    .replace(/\bVersion="[^"]*"/, `Version="${msixVersion(version)}"`)
    .replace(/\bProcessorArchitecture="[^"]*"/, `ProcessorArchitecture="${arch}"`);
  return template.replace(identity, filled);
}

/**
 * Checks a packed bundle's AppxBundleManifest.xml: the Partner Center identity at this version's
 * MSIX version (the Store's version rules apply to the bundle too), and exactly one application
 * package per architecture, each at the same version.
 */
export function checkBundleManifest(xml, version) {
  const name = attr(xml, "Identity", "Name");
  const publisher = attr(xml, "Identity", "Publisher");
  if (name !== IDENTITY.name) throw new Error(`bundle Identity Name is ${name}, Partner Center has ${IDENTITY.name}`);
  if (publisher !== IDENTITY.publisher) {
    throw new Error(`bundle Identity Publisher is ${publisher}, Partner Center has ${IDENTITY.publisher}`);
  }
  const want = msixVersion(version);
  const bundleVersion = attr(xml, "Identity", "Version");
  if (bundleVersion !== want) throw new Error(`bundle Identity Version is ${bundleVersion}, expected ${want}`);
  const packages = [...uncommented(xml).matchAll(/<Package\b[^>]*>/g)]
    .map((m) => m[0])
    .filter((p) => attrOf(p, "Type") !== "resource");
  const arches = packages.map((p) => attrOf(p, "Architecture")).sort();
  if (JSON.stringify(arches) !== JSON.stringify([...ARCHES].sort())) {
    throw new Error(`bundle packages are for ${arches.join(", ") || "nothing"}, expected ${ARCHES.join(", ")}`);
  }
  for (const p of packages) {
    const v = attrOf(p, "Version");
    if (v !== want) throw new Error(`bundle package for ${attrOf(p, "Architecture")} is version ${v}, expected ${want}`);
  }
}

/** The PE machine type of an exe, or null when it isn't a PE file. */
export function peMachine(bytes) {
  if (bytes.length < 0x40 || bytes.readUInt16LE(0) !== 0x5a4d) return null;
  const pe = bytes.readUInt32LE(0x3c);
  if (pe + 6 > bytes.length || bytes.readUInt32LE(pe) !== 0x00004550) return null;
  return bytes.readUInt16LE(pe + 4);
}

function stage({ exe, arch, version, out }) {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const bytes = readFileSync(exe);
  const machine = peMachine(bytes);
  if (machine !== MACHINE[arch]) {
    throw new Error(`${exe} is not an ${arch} exe (PE machine ${machine?.toString(16) ?? "none"})`);
  }
  execFileSync(process.execPath, [join(root, "scripts/check-probe-free.mjs"), exe], { stdio: "inherit" });
  const manifest = renderManifest(readFileSync(join(root, "msix/Package.appxmanifest"), "utf8"), { version, arch });
  mkdirSync(out, { recursive: true });
  if (readdirSync(out).length > 0) throw new Error(`${out} is not empty`);
  copyFileSync(exe, join(out, "murmurvault-desktop.exe"));
  cpSync(join(root, "msix/Assets"), join(out, "Assets"), { recursive: true });
  writeFileSync(join(out, "Package.appxmanifest"), manifest);
  console.log(`staged ${arch} ${msixVersion(version)} in ${out}`);
}

// An .msixbundle is a ZIP64 file; .NET reads it, so let PowerShell take the manifest out.
function checkBundle({ bundle, version }) {
  const dir = mkdtempSync(join(tmpdir(), "msix-"));
  try {
    const xml = join(dir, "AppxBundleManifest.xml");
    const script = [
      "$ErrorActionPreference = 'Stop'",
      "Add-Type -AssemblyName System.IO.Compression.FileSystem",
      "$zip = [IO.Compression.ZipFile]::OpenRead($env:MSIX_BUNDLE)",
      "try {",
      "  $entry = $zip.GetEntry('AppxMetadata/AppxBundleManifest.xml')",
      "  if (-not $entry) { throw 'no AppxMetadata/AppxBundleManifest.xml in the bundle' }",
      "  $reader = [IO.StreamReader]::new($entry.Open())",
      "  try { [IO.File]::WriteAllText($env:MSIX_OUT, $reader.ReadToEnd()) } finally { $reader.Dispose() }",
      "} finally { $zip.Dispose() }",
    ].join("\n");
    execFileSync("pwsh", ["-NoProfile", "-NonInteractive", "-Command", script], {
      env: { ...process.env, MSIX_BUNDLE: resolve(bundle), MSIX_OUT: xml },
      stdio: "inherit",
    });
    checkBundleManifest(readFileSync(xml, "utf8"), version);
    console.log(`${bundle}: ${IDENTITY.name}, ${msixVersion(version)}, ${ARCHES.join(" + ")}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const args = (argv) => {
  const o = {};
  for (let i = 0; i < argv.length; i += 2) {
    if (!argv[i].startsWith("--") || argv[i + 1] === undefined) throw new Error(`bad argument: ${argv[i]}`);
    o[argv[i].slice(2)] = argv[i + 1];
  }
  return o;
};

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [cmd, ...rest] = process.argv.slice(2);
  try {
    const commands = {
      stage: [["exe", "arch", "version", "out"], stage],
      "store-check": [["version"], ({ version }) => console.log(storeBlocker(version) ?? "")],
      "check-bundle": [["bundle", "version"], checkBundle],
    };
    if (!Object.hasOwn(commands, cmd)) {
      throw new Error("usage: msix.mjs stage|store-check|check-bundle … (see the top of scripts/msix.mjs)");
    }
    const [required, run] = commands[cmd];
    const o = args(rest);
    for (const k of required) if (!o[k]) throw new Error(`missing --${k}`);
    run(o);
  } catch (e) {
    console.error(String(e.message ?? e));
    process.exit(1);
  }
}
