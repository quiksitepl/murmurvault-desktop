import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { pickLocale, setLocale, t } from "../src/lib/i18n";
import de from "../src/locales/de.json";
import pl from "../src/locales/pl.json";

afterEach(() => setLocale("en"));

describe("t()", () => {
  it("falls back to the English key and replaces placeholders", () => {
    expect(t("Unknown :thing here", { thing: "key" })).toBe("Unknown key here");
    expect(t(":name and :Name and :NAME", { name: "ada" })).toBe("ada and Ada and ADA");
  });

  it("picks plural forms per locale", () => {
    const key = ":count entry could not be read on this computer.|:count entries could not be read on this computer.";
    expect(t(key, { count: 1 })).toBe("1 entry could not be read on this computer.");
    expect(t(key, { count: 5 })).toBe("5 entries could not be read on this computer.");
    setLocale("pl");
    expect(t(key, { count: 1 })).toBe("Nie udało się odczytać 1 wpisu na tym komputerze.");
    expect(t(key, { count: 3 })).toBe("Nie udało się odczytać 3 wpisów na tym komputerze.");
    setLocale("de");
    expect(t(key, { count: 2 })).toBe("2 Einträge konnten auf diesem Computer nicht gelesen werden.");
  });

  it("uses the account language, else the OS language, else English", () => {
    expect(pickLocale("de", ["pl-PL"])).toBe("de");
    expect(pickLocale(null, ["fr-FR", "pl-PL"])).toBe("pl");
    expect(pickLocale("fr", ["en-US"])).toBe("en");
    expect(pickLocale(undefined, [])).toBe("en");
  });
});

/** Every `t("…")` literal in src. */
const sourceKeys = (): Set<string> => {
  const keys = new Set<string>();
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const path = join(dir, name);
      if (statSync(path).isDirectory()) walk(path);
      else if (/\.(ts|vue)$/.test(name)) {
        const text = readFileSync(path, "utf8");
        for (const m of text.matchAll(/\bt\(\s*"((?:[^"\\]|\\.)*)"/g)) keys.add(JSON.parse(`"${m[1]}"`));
        // Templates use single quotes inside double-quoted attributes.
        for (const m of text.matchAll(/\bt\(\s*'((?:[^'\\]|\\.)*)'/g)) keys.add(m[1]!.replace(/\\'/g, "'"));
      }
    }
  };
  walk(join(__dirname, "../src"));
  return keys;
};

const placeholders = (s: string) => [...new Set(s.match(/:[a-zA-Z]+/g) ?? [])].map((p) => p.toLowerCase()).sort();

describe("dictionaries", () => {
  const dictionaries = { pl: pl as Record<string, string>, de: de as Record<string, string> };

  it("translate every UI string, and nothing else", () => {
    const keys = [...sourceKeys()].sort();
    for (const dict of Object.values(dictionaries)) expect(Object.keys(dict).sort()).toEqual(keys);
  });

  it("keep placeholders and plural forms", () => {
    for (const [lang, dict] of Object.entries(dictionaries)) {
      for (const [key, value] of Object.entries(dict)) {
        expect(placeholders(value), `${lang}: ${key}`).toEqual(placeholders(key));
        if (key.includes("|")) expect(value.split("|").length, `${lang}: ${key}`).toBe(lang === "pl" ? 3 : 2);
      }
    }
  });
});
