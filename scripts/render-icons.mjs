// Renders every app icon from the brand mark (the Lucide "vault" icon, as on
// the web favicon and the mobile app: #fafafa on #0a0a0a).
// Run with `node scripts/render-icons.mjs`. Needs `rsvg-convert` (librsvg),
// `magick` (ImageMagick) and, for the .icns, macOS `iconutil`.
//
// - macOS (`icon.icns`): Apple's icon grid: an 824 × 824 rounded tile on a
//   1024 canvas, with the system's drop shadow, the mark at the mobile
//   icon's proportions inside it.
// - Windows and the window icon (`icon.ico`, the PNGs, the Store tiles): a
//   full-canvas tile; small sizes get a heavier stroke to stay legible.
// - Menu bar (`tray-template.png`, macOS): the bare mark in black on
//   transparent, used as a template image (the system tints it).
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const icons = fileURLToPath(new URL("../src-tauri/icons/", import.meta.url));
const background = "#0a0a0a";
const foreground = "#fafafa";

// Lucide "vault" (ISC License, Copyright (c) 2026 Lucide Icons and Contributors).
const markBody = `
  <rect width="18" height="18" x="3" y="3" rx="2" />
  <circle cx="7.5" cy="7.5" r=".5" fill="currentColor" />
  <path d="m7.9 7.9 2.7 2.7" />
  <circle cx="16.5" cy="7.5" r=".5" fill="currentColor" />
  <path d="m13.4 10.6 2.7-2.7" />
  <circle cx="7.5" cy="16.5" r=".5" fill="currentColor" />
  <path d="m7.9 16.1 2.7-2.7" />
  <circle cx="16.5" cy="16.5" r=".5" fill="currentColor" />
  <path d="m13.4 13.4 2.7 2.7" />
  <circle cx="12" cy="12" r="2" />`;

/** The mark as a nested 24-unit SVG placed at (x, y) with side `size`. */
const mark = (x, y, size, { color = foreground, stroke = 2.25 } = {}) =>
  `<svg x="${x}" y="${y}" width="${size}" height="${size}" viewBox="0 0 24 24" color="${color}" fill="none"
    stroke="currentColor" stroke-width="${stroke}" stroke-linecap="round" stroke-linejoin="round">${markBody}</svg>`;

const svg = (size, body, defs = "") =>
  `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 ${size} ${size}">${defs}${body}</svg>`;

/** macOS: Apple's grid on a 1024 canvas (tile 824 at 100, corner 185.4), drop shadow below. */
const macos = () => {
  const defs = `<defs>
    <filter id="shadow" x="-20%" y="-20%" width="140%" height="140%">
      <feGaussianBlur in="SourceAlpha" stdDeviation="14" />
      <feOffset dy="12" result="blur" />
      <feComponentTransfer><feFuncA type="linear" slope="0.35" /></feComponentTransfer>
      <feMerge><feMergeNode /><feMergeNode in="SourceGraphic" /></feMerge>
    </filter>
  </defs>`;
  const tile = `<rect x="100" y="100" width="824" height="824" rx="185.4" fill="${background}" filter="url(#shadow)" />
    <rect x="101" y="101" width="822" height="822" rx="184.4" fill="none" stroke="#ffffff" stroke-opacity="0.08" stroke-width="2" />`;
  const side = 580;
  return svg(1024, tile + mark((1024 - side) / 2, (1024 - side) / 2, side), defs);
};

/** Windows and window icons: a full-canvas tile; heavier strokes below 48 px. */
const windows = (size) => {
  const stroke = size <= 24 ? 3 : size <= 48 ? 2.6 : 2.25;
  const side = size * (size <= 32 ? 0.8 : 0.7);
  const tile = `<rect width="${size}" height="${size}" rx="${size * 0.2}" fill="${background}" />`;
  return svg(size, tile + mark((size - side) / 2, (size - side) / 2, side, { stroke }));
};

/** macOS menu bar template: black mark, 18 pt glyph in a 22 pt square (@2x). */
const trayTemplate = () => svg(44, mark(4, 4, 36, { color: "#000000", stroke: 2 }));

const work = mkdtempSync(join(tmpdir(), "murmurvault-icons-"));
const render = (source, size, output) => {
  execFileSync("rsvg-convert", [`--width=${size}`, `--height=${size}`, `--output=${output}`], { input: source });
  // 32-bit RGBA everywhere (rsvg writes RGB for opaque images).
  execFileSync("magick", [output, "-define", "png:color-type=6", `PNG32:${output}`]);
};

try {
  // macOS .icns
  const iconset = join(work, "icon.iconset");
  mkdirSync(iconset);
  const mac = macos();
  for (const base of [16, 32, 128, 256, 512]) {
    render(mac, base, join(iconset, `icon_${base}x${base}.png`));
    render(mac, base * 2, join(iconset, `icon_${base}x${base}@2x.png`));
  }
  execFileSync("iconutil", ["-c", "icns", iconset, "-o", join(icons, "icon.icns")]);

  // Windows .ico (each size drawn for its size)
  const icoSizes = [16, 24, 32, 48, 64, 128, 256];
  const icoParts = icoSizes.map((s) => {
    const out = join(work, `ico-${s}.png`);
    render(windows(s), s, out);
    return out;
  });
  execFileSync("magick", [...icoParts, join(icons, "icon.ico")]);

  // Window icon PNGs and the Store / Start tiles
  const pngs = {
    "32x32.png": 32,
    "64x64.png": 64,
    "128x128.png": 128,
    "128x128@2x.png": 256,
    "icon.png": 512,
    "Square30x30Logo.png": 30,
    "Square44x44Logo.png": 44,
    "Square71x71Logo.png": 71,
    "Square89x89Logo.png": 89,
    "Square107x107Logo.png": 107,
    "Square142x142Logo.png": 142,
    "Square150x150Logo.png": 150,
    "Square284x284Logo.png": 284,
    "Square310x310Logo.png": 310,
    "StoreLogo.png": 50,
  };
  for (const [name, size] of Object.entries(pngs)) render(windows(size), size, join(icons, name));

  render(trayTemplate(), 44, join(icons, "tray-template.png"));

  // The sources, for review and for anyone re-drawing at another size.
  writeFileSync(join(icons, "source-macos.svg"), mac);
  writeFileSync(join(icons, "source-windows.svg"), windows(256));
} finally {
  rmSync(work, { recursive: true, force: true });
}
