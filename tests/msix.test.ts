import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { checkBundleManifest, IDENTITY, msixVersion, peMachine, renderManifest, storeBlocker } from "../scripts/msix.mjs";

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
    expect(() => msixVersion("1.02.3")).toThrow();
    expect(() => msixVersion("01.2.3")).toThrow();
  });

  it("lets only stable versions from 1.0.0 on go to the Store", () => {
    expect(storeBlocker("1.0.0")).toBeNull();
    expect(storeBlocker("2.10.3")).toBeNull();
    // Same MSIX version as the stable release.
    expect(storeBlocker("1.2.0-rc.1")).toMatch(/pre-release/);
    // Microsoft: the first part of a Store package version can't be 0.
    expect(storeBlocker("0.1.0")).toMatch(/start with 0/);
    expect(storeBlocker("0.9.9")).toMatch(/start with 0/);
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
    expect(() =>
      renderManifest(template.replace("<PublisherDisplayName>Patryk Imioła<", "<PublisherDisplayName>Patryk Imiola<"), {
        version: "1.0.0",
        arch: "x64",
      }),
    ).toThrow(/PublisherDisplayName/);
    expect(() => renderManifest(template, { version: "1.0.0", arch: "x86" })).toThrow(/architecture/);
  });

  it("refuses a template without the attributes it fills in", () => {
    for (const a of ["Version", "ProcessorArchitecture"]) {
      const broken = template.replace(new RegExp(`(<Identity\\b[^>]*?)\\s${a}="[^"]*"`), "$1");
      expect(broken).not.toBe(template);
      expect(() => renderManifest(broken, { version: "1.0.0", arch: "x64" })).toThrow(new RegExp(a));
    }
  });

  it("reads the identity from the element, not from a comment", () => {
    const commented = `<!-- <Identity Name="PatrykImioa.MurmurVault" Publisher="${IDENTITY.publisher}" /> -->\n${template.replace(
      "PatrykImioa.MurmurVault",
      "Other",
    )}`;
    expect(() => renderManifest(commented, { version: "1.0.0", arch: "x64" })).toThrow(/Identity Name/);
  });

  it("keeps launch at login wired to the TaskId Rust uses", () => {
    const rust = readFileSync(join(__dirname, "../src-tauri/src/settings.rs"), "utf8");
    const taskId = /TaskId="([^"]+)"/.exec(template)?.[1];
    expect(taskId).toBeTruthy();
    expect(rust).toContain(`"${taskId}"`);
  });
});

describe("packed bundle", () => {
  const bundle = ({
    name = IDENTITY.name,
    publisher = IDENTITY.publisher,
    version = "1.4.2.0",
    packages = [
      ["x64", "1.4.2.0"],
      ["arm64", "1.4.2.0"],
    ],
  } = {}) => `<?xml version="1.0" encoding="UTF-8"?>
<Bundle xmlns="http://schemas.microsoft.com/appx/2013/bundle" SchemaVersion="5.0">
  <Identity Name="${name}" Publisher="${publisher}" Version="${version}" />
  <Packages>
${packages
  .map(
    ([arch, v], i) =>
      `    <Package Type="application" Version="${v}" Architecture="${arch}" FileName="MurmurVault_${arch}.msix" Offset="${i}" Size="1">
      <Resources><Resource Language="EN-US" /></Resources>
    </Package>`,
  )
  .join("\n")}
  </Packages>
</Bundle>`;

  it("accepts the identity with one package per architecture at the MSIX version", () => {
    expect(() => checkBundleManifest(bundle(), "1.4.2")).not.toThrow();
    expect(() => checkBundleManifest(bundle(), "1.4.2-rc.1")).not.toThrow();
  });

  it("refuses a wrong identity, version or architecture set", () => {
    expect(() => checkBundleManifest(bundle({ name: "MurmurVault" }), "1.4.2")).toThrow(/Name/);
    expect(() => checkBundleManifest(bundle({ publisher: "CN=X" }), "1.4.2")).toThrow(/Publisher/);
    // winapp 0.8 copies the package version; a date-based default would outrank later releases.
    expect(() => checkBundleManifest(bundle({ version: "2026.1208.1200.0" }), "1.4.2")).toThrow(/Identity Version/);
    expect(() => checkBundleManifest(bundle(), "1.4.3")).toThrow(/Identity Version is 1\.4\.2\.0, expected 1\.4\.3\.0/);
    expect(() => checkBundleManifest(bundle({ version: "1.4.3.0" }), "1.4.3")).toThrow(/version 1\.4\.2\.0, expected 1\.4\.3\.0/);
    expect(() => checkBundleManifest(bundle({ packages: [["x64", "1.4.2.0"]] }), "1.4.2")).toThrow(/x64, expected/);
    expect(() =>
      checkBundleManifest(
        bundle({
          packages: [
            ["x64", "1.4.2.0"],
            ["x64", "1.4.2.0"],
          ],
        }),
        "1.4.2",
      ),
    ).toThrow(/expected/);
    expect(() =>
      checkBundleManifest(
        bundle({
          packages: [
            ["x64", "1.4.2.0"],
            ["arm64", "1.4.1.0"],
          ],
        }),
        "1.4.2",
      ),
    ).toThrow(/arm64 is version 1\.4\.1\.0/);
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

  it("reads nothing past the end of a truncated file", () => {
    const b = pe(0x8664);
    b.writeUInt32LE(0xfe, 0x3c);
    expect(peMachine(b)).toBeNull();
    expect(peMachine(pe(0x8664).subarray(0, 0x84))).toBeNull();
  });
});
