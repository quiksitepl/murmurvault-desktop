import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { IDENTITY, msixVersion, peMachine, renderManifest } from "../scripts/msix.mjs";

const template = readFileSync(join(__dirname, "../msix/Package.appxmanifest"), "utf8");

describe("MSIX version", () => {
  it("maps X.Y.Z, with or without a pre-release part, to X.Y.Z.0", () => {
    expect(msixVersion("1.2.3")).toBe("1.2.3.0");
    expect(msixVersion("0.1.0-rc.1")).toBe("0.1.0.0");
  });

  it("refuses what MSIX can't hold", () => {
    expect(() => msixVersion("1.2")).toThrow();
    expect(() => msixVersion("v1.2.3")).toThrow();
    expect(() => msixVersion("1.70000.0")).toThrow();
    expect(() => msixVersion("0.0.0")).toThrow();
  });
});

describe("manifest", () => {
  it("carries the Partner Center identity exactly (plan §5)", () => {
    expect(IDENTITY).toEqual({
      name: "PatrykImioa.MurmurVault",
      publisher: "CN=D5920F43-B9F3-441C-96C8-9AC6A051130F",
      publisherDisplayName: "Patryk Imioła",
    });
    const out = renderManifest(template, { version: "1.4.2", arch: "arm64" });
    expect(out).toContain('Name="PatrykImioa.MurmurVault"');
    expect(out).toContain('Publisher="CN=D5920F43-B9F3-441C-96C8-9AC6A051130F"');
    expect(out).toContain("<PublisherDisplayName>Patryk Imioła</PublisherDisplayName>");
  });

  it("fills in the version and architecture and changes nothing else", () => {
    const out = renderManifest(template, { version: "1.4.2", arch: "arm64" });
    expect(out).toMatch(/<Identity[^>]*Version="1\.4\.2\.0"[^>]*ProcessorArchitecture="arm64"/s);
    // Only the Identity element differs.
    const strip = (s: string) => s.replace(/<Identity\b[^>]*>/, "");
    expect(strip(out)).toBe(strip(template));
    // Other Version attributes (MinVersion …) stay.
    expect(out).toContain('MinVersion="10.0.19045.0"');
  });

  it("refuses a changed identity or an unknown architecture", () => {
    expect(() => renderManifest(template.replace("PatrykImioa.MurmurVault", "MurmurVault"), { version: "1.0.0", arch: "x64" })).toThrow(
      /Identity Name/,
    );
    expect(() => renderManifest(template.replace("CN=D5920F43", "CN=X"), { version: "1.0.0", arch: "x64" })).toThrow(
      /Publisher/,
    );
    expect(() => renderManifest(template, { version: "1.0.0", arch: "x86" })).toThrow(/architecture/);
  });

  it("keeps launch at login wired to the TaskId Rust uses", () => {
    const rust = readFileSync(join(__dirname, "../src-tauri/src/settings.rs"), "utf8");
    const taskId = /TaskId="([^"]+)"/.exec(template)?.[1];
    expect(taskId).toBeTruthy();
    expect(rust).toContain(`"${taskId}"`);
  });
});

describe("PE machine", () => {
  const pe = (machine: number) => {
    const b = Buffer.alloc(0x100);
    b.writeUInt16LE(0x5a4d, 0);
    b.writeUInt32LE(0x80, 0x3c);
    b.writeUInt32LE(0x00004550, 0x80);
    b.writeUInt16LE(machine, 0x84);
    return b;
  };

  it("reads x64 and ARM64, and nothing from a non-PE file", () => {
    expect(peMachine(pe(0x8664))).toBe(0x8664);
    expect(peMachine(pe(0xaa64))).toBe(0xaa64);
    expect(peMachine(Buffer.from("#!/bin/sh\n"))).toBeNull();
  });
});
