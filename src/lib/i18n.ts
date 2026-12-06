import { ref } from "vue";
import de from "../locales/de.json";
import pl from "../locales/pl.json";

/**
 * UI strings, the web app's way (murmurvault `resources/js/lib/i18n.ts`):
 * keys are the English text, English is the fallback, `:placeholder`
 * replacement (with `:Ucfirst` / `:UPPER`), Laravel pipe plurals chosen by
 * `count`. Dictionaries reuse the web's wording and glossary.
 *
 * Call `t()` at render time only, never at module top level: the locale
 * can change while the app runs.
 */

export const LOCALES = ["en", "pl", "de"] as const;
export type Locale = (typeof LOCALES)[number];

const dictionaries: Record<Locale, Record<string, string>> = { en: {}, pl, de };

export const locale = ref<Locale>("en");

/** A supported locale for `tag` (e.g. "pl-PL" → "pl"), or null. */
export const supportedLocale = (tag: string | null | undefined): Locale | null => {
  const language = (tag ?? "").toLowerCase().split(/[-_]/)[0] ?? "";
  return (LOCALES as readonly string[]).includes(language) ? (language as Locale) : null;
};

/**
 * The account's language when set (`me.locale`, the web's setting), else
 * the OS language when supported, else English.
 */
export const pickLocale = (account: string | null | undefined, os: readonly string[]): Locale =>
  supportedLocale(account) ?? os.map(supportedLocale).find((l) => l !== null) ?? "en";

export const setLocale = (next: Locale) => {
  locale.value = next;
  document.documentElement.lang = next;
};

type Replacements = Record<string, string | number>;

export function t(key: string, replacements: Replacements = {}): string {
  let line = dictionaries[locale.value][key] ?? key;
  if (typeof replacements.count === "number" && line.includes("|")) {
    line = choose(line, replacements.count, locale.value);
  }
  return applyReplacements(line, replacements);
}

function applyReplacements(line: string, replacements: Replacements): string {
  // Longest names first so `:items` is never clobbered by `:item`.
  const names = Object.keys(replacements).sort((a, b) => b.length - a.length);
  return names.reduce((carry, name) => {
    const value = String(replacements[name]);
    return carry
      .replaceAll(`:${name.toUpperCase()}`, value.toUpperCase())
      .replaceAll(`:${ucfirst(name)}`, ucfirst(value))
      .replaceAll(`:${name}`, value);
  }, line);
}

/**
 * Laravel `trans_choice` pipe syntax: explicit `{n}` / `[a,b]` / `[a,*]`
 * conditions win, otherwise the locale's plural-form index picks a segment.
 */
function choose(line: string, count: number, lang: Locale): string {
  const segments = line.split("|");
  for (const segment of segments) {
    const value = extractFromString(segment, count);
    if (value !== null) return value.trim();
  }
  const stripped = segments.map((s) => s.replace(/^[{[]([^[\]{}]*)[}\]]/, ""));
  const index = pluralIndex(lang, count);
  return ((stripped.length === 1 || index >= stripped.length ? stripped[0] : stripped[index]) ?? "").trim();
}

function extractFromString(segment: string, count: number): string | null {
  const match = segment.match(/^[{[]([^[\]{}]*)[}\]](.*)/s);
  if (!match) return null;
  const condition = match[1] ?? "";
  const value = match[2] ?? "";
  if (condition.includes(",")) {
    const [from, to] = condition.split(",", 2);
    if (to === "*" && count >= Number(from)) return value;
    if (from === "*" && count <= Number(to)) return value;
    if (count >= Number(from) && count <= Number(to)) return value;
    return null;
  }
  return Number(condition) === count ? value : null;
}

/** Laravel's MessageSelector rules for the supported locales. */
function pluralIndex(lang: Locale, count: number): number {
  if (lang === "pl") {
    if (count === 1) return 0;
    const mod10 = count % 10;
    const mod100 = count % 100;
    return mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14) ? 1 : 2;
  }
  return count === 1 ? 0 : 1;
}

function ucfirst(value: string): string {
  return value.charAt(0).toUpperCase() + value.slice(1);
}
