import { beforeEach, describe, expect, it } from "vitest";
import { needsPermission, noticeMessage } from "../src/lib/autotype";
import { setLocale } from "../src/lib/i18n";

const notice = (code: string, reason: string | null = null, eventsPosted: number | null = null) => ({
  code,
  reason,
  eventsPosted,
});

describe("auto-type notices", () => {
  beforeEach(() => setLocale("en"));

  it("say why a run stopped, and whether keys had already gone out", () => {
    expect(noticeMessage(notice("ABORTED", "FOCUS_CHANGED", 0))).toBe(
      "Auto-type stopped: the focus moved to another field.",
    );
    expect(noticeMessage(notice("ABORTED", "CANCELLED", 9))).toBe(
      "Auto-type stopped: the vault locked. Part of the entry may already be typed. Check the field.",
    );
    expect(noticeMessage(notice("INJECTION", null, 3))).toContain("Part of the entry");
    expect(noticeMessage(notice("ABORTED", "SOMETHING_NEW", 0))).toBe("Auto-type stopped.");
    expect(noticeMessage(notice("ABORTED", "NOT_TEXT_FIELD", 3))).toContain("not a text field");
    expect(noticeMessage(notice("E_NOTHING_TO_TYPE"))).toContain("nothing to type");
  });

  it("cover command errors and never name the Secure Input app", () => {
    expect(noticeMessage(notice("E_TOP_SECRET"))).toBe("Top secrets are revealed on the web for now.");
    expect(noticeMessage(notice("E_LOCKED"))).toBe("Vault is locked.");
    expect(noticeMessage(notice("SPAWN_FAILED"))).toBe("Something went wrong. Try again.");
    expect(noticeMessage(notice("SECURE_INPUT"))).toMatch(/^An app has secure keyboard entry/);
  });

  it("offer System Settings only for the permission", () => {
    expect(needsPermission(notice("NOT_PERMITTED"))).toBe(true);
    expect(needsPermission(notice("ABORTED", "PERMISSION_LOST", 2))).toBe(true);
    expect(needsPermission(notice("ABORTED", "FOCUS_CHANGED", 2))).toBe(false);
    expect(needsPermission(null)).toBe(false);
  });

  it("say why a browser page's match must be chosen", () => {
    expect(noticeMessage(notice("URL_UNKNOWN"))).toBe(
      "MurmurVault couldn't read this page's address. Check that you're on the right site, then choose the login to type.",
    );
    expect(needsPermission(notice("URL_UNKNOWN"))).toBe(false);
    expect(noticeMessage(notice("PAGE_CHANGED"))).toBe(
      "MurmurVault couldn't confirm that the page is still on the site this login matched, so nothing was typed. Press the shortcut again.",
    );
  });

  it("are translated", () => {
    setLocale("pl");
    expect(noticeMessage(notice("BUSY"))).toBe("Autowpisywanie już trwa.");
    expect(noticeMessage(notice("URL_UNKNOWN"))).toBe(
      "MurmurVault nie mógł odczytać adresu tej strony. Sprawdź, czy to właściwa witryna, i wybierz login do wpisania.",
    );
  });
});
