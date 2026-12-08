import { beforeEach, describe, expect, it, vi } from "vitest";
import { createApp, defineComponent, h } from "vue";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...args: unknown[]) => invoke(...args) }));

import { errorCode, installCrashReports, reportError, resetCrashReportsForTests } from "../src/lib/crash";

const sent = () =>
  invoke.mock.calls
    .filter(([c]) => c === "crash_report")
    .map(([, a]) => {
      expect(typeof (a as { takenAt: unknown }).takenAt).toBe("number");
      return { code: (a as { code: string }).code };
    });

beforeEach(() => {
  invoke.mockReset();
  invoke.mockResolvedValue(true);
  resetCrashReportsForTests();
});

describe("crash reports from the webview", () => {
  it("send an error code, never a message", () => {
    expect(errorCode({ code: "E_CLIPBOARD", status: 0, message: "secret" })).toBe("E_CLIPBOARD");
    expect(errorCode({ code: "not a code: hunter2", status: 0, message: null })).toBe("E_UI_EXCEPTION");
    expect(errorCode(new TypeError("cannot read hunter2"))).toBe("E_UI_TYPE_ERROR");
    expect(errorCode(new Error("hunter2"))).toBe("E_UI_EXCEPTION");
    expect(errorCode("hunter2")).toBe("E_UI_EXCEPTION");
    const fake = new Error("x");
    fake.name = "constructor";
    expect(errorCode(fake)).toBe("E_UI_EXCEPTION");
  });

  it("report uncaught errors of the app, a few per run", () => {
    const Boom = defineComponent({
      setup() {
        throw new RangeError("hunter2");
      },
      render: () => h("div"),
    });
    const app = createApp(Boom);
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    installCrashReports(app);
    app.mount(document.createElement("div"));
    expect(sent()).toEqual([{ code: "E_UI_RANGE_ERROR" }]);
    expect(JSON.stringify(invoke.mock.calls)).not.toContain("hunter2");
    logged.mockRestore();
  });

  it("stop after ten taken, and errors while reports are off don't count", async () => {
    invoke.mockResolvedValue(false);
    for (let i = 0; i < 20; i++) {
      reportError(new Error("off"));
      await Promise.resolve();
      await Promise.resolve();
    }
    expect(sent()).toHaveLength(20);
    invoke.mockClear();
    invoke.mockResolvedValue(true);
    for (let i = 0; i < 20; i++) {
      reportError(new Error("on"));
      await Promise.resolve();
      await Promise.resolve();
    }
    expect(sent()).toHaveLength(10);
  });

  it("don't pass the limit in a burst of errors before Rust answers", () => {
    invoke.mockReturnValue(new Promise(() => {}));
    for (let i = 0; i < 20; i++) reportError(new Error("burst"));
    expect(sent()).toHaveLength(10);
  });
});
