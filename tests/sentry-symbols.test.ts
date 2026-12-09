import { describe, expect, it } from "vitest";
import { apiBase, lineTableFile, lookupUrl, normalizeId } from "../scripts/sentry-symbols.mjs";

// The org token format, with a made-up payload and secret.
const orgToken = (payload: object) =>
  `sntrys_${Buffer.from(JSON.stringify(payload)).toString("base64")}_${Buffer.alloc(32, 7).toString("base64").replace(/=+$/, "")}`;

describe("Sentry API base", () => {
  it("uses the URL an org token carries, like sentry-cli", () => {
    expect(apiBase(orgToken({ org: "murmurvault", url: "https://sentry.io/" }), "https://de.sentry.io")).toBe(
      "https://sentry.io",
    );
  });

  it("falls back to SENTRY_URL", () => {
    expect(apiBase(orgToken({ org: "murmurvault", url: null }), "https://de.sentry.io/")).toBe("https://de.sentry.io");
    expect(apiBase("sntryu_0123456789abcdef", "https://de.sentry.io")).toBe("https://de.sentry.io");
    expect(apiBase("sntrys_not-base64-json_x", "https://de.sentry.io")).toBe("https://de.sentry.io");
  });
});

describe("Debug files lookup", () => {
  // Sentry compares debug_id exactly, and dwarfdump prints upper case.
  it("asks for the id in Sentry's stored form", () => {
    expect(lookupUrl("https://sentry.io", "murmurvault", "murmurvault-desktop", "AD70A3FE-F8B7-3FB0-9033-70527C155856")).toBe(
      "https://sentry.io/api/0/projects/murmurvault/murmurvault-desktop/files/dsyms/?debug_id=ad70a3fe-f8b7-3fb0-9033-70527c155856",
    );
    expect(lookupUrl("https://sentry.io", "o", "p", "ad70a3fe-f8b7-3fb0-9033-70527c155856-0")).toMatch(
      /\?debug_id=ad70a3fe-f8b7-3fb0-9033-70527c155856$/,
    );
    expect(lookupUrl("https://sentry.io", "o", "p", "06A22DD1-DD08-4019-A0BE-1C0211240669-1")).toMatch(
      /\?debug_id=06a22dd1-dd08-4019-a0be-1c0211240669-1$/,
    );
  });
});

describe("Debug-information file for a debug id", () => {
  const dsym = {
    debugId: "ad70a3fe-f8b7-3fb0-9033-70527c155856",
    objectName: "murmurvault_desktop",
    cpuName: "x86_64",
    symbolType: "macho",
    data: { type: "dbg", features: ["symtab", "debug"] },
  };
  const exe = {
    debugId: "06a22dd1-dd08-4019-a0be-1c0211240669-1",
    objectName: "murmurvault-desktop.exe",
    cpuName: "x86_64",
    symbolType: "pe",
    data: { type: "exe", features: ["unwind"] },
  };
  const pdb = { ...exe, objectName: "murmurvault_desktop.pdb", symbolType: "pdb", data: { features: ["debug", "symtab"] } };

  it("matches ids whatever their case or a -0 age", () => {
    expect(lineTableFile([dsym], "AD70A3FE-F8B7-3FB0-9033-70527C155856")).toBe(dsym);
    expect(lineTableFile([dsym], "ad70a3fe-f8b7-3fb0-9033-70527c155856-0")).toBe(dsym);
    expect(normalizeId(" 06A22DD1-DD08-4019-A0BE-1C0211240669-1 ")).toBe("06a22dd1-dd08-4019-a0be-1c0211240669-1");
  });

  it("needs a file with debug information, not only unwind information", () => {
    expect(lineTableFile([exe], exe.debugId)).toBeNull();
    expect(lineTableFile([exe, pdb], exe.debugId)).toBe(pdb);
  });

  it("refuses other ids, other ages and answers that aren't a list", () => {
    expect(lineTableFile([dsym], "f740d9d0-81de-3623-a416-7543653c10df")).toBeNull();
    expect(lineTableFile([pdb], "06a22dd1-dd08-4019-a0be-1c0211240669-2")).toBeNull();
    expect(lineTableFile([], dsym.debugId)).toBeNull();
    expect(lineTableFile({ detail: "nope" }, dsym.debugId)).toBeNull();
  });
});
