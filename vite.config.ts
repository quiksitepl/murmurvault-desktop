import { resolve } from "node:path";
import tailwindcss from "@tailwindcss/vite";
import vue from "@vitejs/plugin-vue";
import { defineConfig } from "vitest/config";

// Tauri serves ui-dist from its own protocol; the dev server only listens on
// loopback. No source maps in builds: the bundle is shipped as-is. Two
// pages: the main window (index.html) and the palette (palette.html).
export default defineConfig({
  plugins: [vue(), tailwindcss()],
  clearScreen: false,
  server: { host: "127.0.0.1", port: 1420, strictPort: true },
  envPrefix: ["VITE_", "TAURI_ENV_"],
  build: {
    outDir: "ui-dist",
    emptyOutDir: true,
    target: "safari17",
    sourcemap: false,
    rollupOptions: {
      input: {
        main: resolve(__dirname, "index.html"),
        palette: resolve(__dirname, "palette.html"),
      },
    },
  },
  test: { environment: "jsdom", include: ["tests/**/*.test.ts"] },
});
