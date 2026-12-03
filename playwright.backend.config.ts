import { defineConfig } from "@playwright/test";

const exe = process.env.PW_CHROMIUM_PATH;
export default defineConfig({
  testDir: "e2e-backend",
  timeout: 180_000,
  retries: 0,
  use: {
    baseURL: "http://localhost:5173",
    launchOptions: exe ? { executablePath: exe, args: ["--no-sandbox", "--disable-gpu"] } : {},
  },
});
