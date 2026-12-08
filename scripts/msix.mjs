#!/usr/bin/env node
// Stages one architecture's MSIX folder for `winapp pack` (plan Q4, §5).
//
//   node scripts/msix.mjs stage --exe <murmurvault-desktop.exe> --arch x64|arm64 \
//     --version <X.Y.Z[-pre]> --out <dir>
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
import { copyFileSync, cpSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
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
 * packages are for sideload tests only, never for the Store.
 */
export function msixVersion(version) {
  const m = /^(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?$/.exec(version);
  if (!m) throw new Error(`not a version: ${version}`);
  const parts = m.slice(1, 4).map(Number);
  if (parts.some((p) => p > 65535)) throw new Error(`MSIX version parts must be at most 65535: ${version}`);
  if (parts[0] === 0 && parts[1] === 0 && parts[2] === 0) throw new Error("0.0.0 is not a release version");
  return `${parts.join(".")}.0`;
}

const attr = (xml, element, name) => {
  const el = new RegExp(`<${element}\\b[^>]*>`).exec(xml)?.[0];
  return el ? new RegExp(`\\b${name}="([^"]*)"`).exec(el)?.[1] : undefined;
};
const element = (xml, name) => new RegExp(`<${name}>([^<]*)</${name}>`).exec(xml)?.[1];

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
  const identity = /<Identity\b[^>]*>/.exec(template)[0];
  const filled = identity
    .replace(/\bVersion="[^"]*"/, `Version="${msixVersion(version)}"`)
    .replace(/\bProcessorArchitecture="[^"]*"/, `ProcessorArchitecture="${arch}"`);
  return template.replace(identity, filled);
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
    if (cmd !== "stage") throw new Error("usage: msix.mjs stage --exe <exe> --arch x64|arm64 --version <v> --out <dir>");
    const o = args(rest);
    for (const k of ["exe", "arch", "version", "out"]) if (!o[k]) throw new Error(`missing --${k}`);
    stage(o);
  } catch (e) {
    console.error(String(e.message ?? e));
    process.exit(1);
  }
}
