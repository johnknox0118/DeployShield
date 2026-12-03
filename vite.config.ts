/// <reference types="vitest" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "node:path";

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      "/api": {
        target: process.env.VITE_DEV_PROXY_TARGET ?? "http://localhost:8080",
        changeOrigin: true,
      },
    },
  },
  build: { chunkSizeWarningLimit: 1000, rollupOptions: { output: { manualChunks(id) { if (id.includes("node_modules/cytoscape")) return "cytoscape"; if (id.includes("node_modules/recharts") || id.includes("node_modules/d3-")) return "charts"; if (id.includes("node_modules/motion") || id.includes("node_modules/framer-motion")) return "motion"; } } } },
  resolve: { alias: { "@": path.resolve(__dirname, "src") } },
  test: { exclude: ["e2e/**", "e2e-backend/**", "node_modules/**"], globals: true, environment: "jsdom", setupFiles: ["src/tests/setup.ts"] },
});
