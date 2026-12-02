import { defineConfig } from "@playwright/test";
// Optional: PW_CHROMIUM_PATH lets CI/sandboxes without the Playwright CDN use a locally provided Chromium.
const exe = process.env.PW_CHROMIUM_PATH;
export default defineConfig({
  testDir: "e2e", timeout: 60_000, retries: 0,
  webServer: { command: "npm run dev -- --port 5173", url: "http://localhost:5173", reuseExistingServer: true },
  use: { baseURL: "http://localhost:5173", launchOptions: exe ? { executablePath: exe, args: ["--no-sandbox", "--disable-gpu"] } : {} },
});
