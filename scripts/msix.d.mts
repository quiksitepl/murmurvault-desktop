// Types for scripts/msix.mjs (used by tests/msix.test.ts).
export declare const IDENTITY: { name: string; publisher: string; publisherDisplayName: string };
export declare const ARCHES: string[];
export declare function msixVersion(version: string): string;
export declare function renderManifest(template: string, opts: { version: string; arch: string }): string;
export declare function peMachine(bytes: Buffer): number | null;
