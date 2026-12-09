// Types for scripts/sentry-symbols.mjs (used by tests/sentry-symbols.test.ts).
export declare function apiBase(token: string, fallback: string): string;
export declare function normalizeId(id: string): string;
export declare function lookupUrl(base: string, org: string, project: string, id: string): string;
export declare function lineTableFile(files: unknown, id: string): { objectName: string; cpuName: string; symbolType: string } | null;
