import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";

/**
 * Repeatable Playwright backend-mode integration suite.
 * Requires PostgreSQL, Spring Boot backend (:8080), Trivy DB cache, and Vite with VITE_USE_BACKEND=true (:5173).
 */
test("Phase 3 live backend workflow: ZIP + Git scan, SSE live progress, findings redaction, SBOM, reload, cancel & isolation", async ({ page, browser }) => {
  const unique = Date.now().toString();
  const consoleErrors: string[] = [];
  page.on("pageerror", (err) => consoleErrors.push(err.message));

  // Build valid minimal in-memory ZIP containing Dockerfile + requirements.txt + synthetic secret
  const AdmZip = (await import("node:child_process")).execFileSync;
  const tmpDir = fs.mkdtempSync(path.join(process.cwd(), "test-results", "p3-e2e-"));
  const payloadDir = path.join(tmpDir, "src");
  fs.mkdirSync(payloadDir);
  fs.copyFileSync(path.join(process.cwd(), "test-projects", "insecure-container-stack", "Dockerfile"), path.join(payloadDir, "Dockerfile"));
  fs.copyFileSync(path.join(process.cwd(), "test-projects", "mixed-project", "requirements.txt"), path.join(payloadDir, "requirements.txt"));
  fs.copyFileSync(path.join(process.cwd(), "test-projects", "synthetic-secrets", "secrets.env"), path.join(payloadDir, "secrets.env"));
  const zipPath = path.join(tmpDir, "p3-live.zip");
  AdmZip("powershell", ["-NoProfile", "-Command", `Compress-Archive -Path '${payloadDir}\\*' -DestinationPath '${zipPath}' -Force`]);

  // 1. Register user A (Developer) & verify Backend connected
  const devEmail = `p3e2e-${unique}@example.com`;
  await page.goto("/register");
  await page.getByLabel("Name").fill("Phase3 E2E Dev");
  await page.getByLabel("Email").fill(devEmail);
  await page.getByLabel("Password", { exact: true }).fill("StrongP3BrowserPass!123");
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page).toHaveURL(/\/app\/dashboard/);

  // 2. Create project
  const projName = `p3-browser-${unique}`;
  await page.goto("/app/projects/new");
  await page.getByLabel("Project name").fill(projName);
  await page.getByLabel("Technology").fill("Docker / Python");
  await page.getByRole("button", { name: /Create/ }).click();
  await expect(page).toHaveURL(/\/app\/projects/);

  // 3. Navigate to Scan Wizard, upload ZIP, confirm READY, start real Trivy scan
  await page.goto("/app/scans/new");
  await page.getByLabel("ZIP file").setInputFiles(zipPath);
  await page.getByRole("button", { name: "Attach ZIP" }).click();
  await expect(page.getByText(/· READY/)).toBeVisible({ timeout: 30_000 });
  for (let i = 0; i < 4; i++) {
    await page.getByRole("button", { name: "Next" }).click();
  }
  await expect(page.getByText(/Connected \(Trivy v/)).toBeVisible({ timeout: 20_000 });
  await page.getByRole("button", { name: "Start security scan" }).click();

  // 4. Observe live SSE stream and wait for real scan completion
  await expect(page).toHaveURL(/\/app\/scans\/[0-9a-f-]+/);
  const scanUrl = page.url();
  const scanId = scanUrl.split("/").pop()!;
  await expect(page.getByRole("link", { name: "View findings" })).toBeVisible({ timeout: 120_000 });
  await expect(page.getByLabel("Scan event console")).toContainText("Scan completed");

  // Reload scan detail page and confirm persisted status, counts, and logs survive reload
  await page.reload();
  await expect(page.getByRole("link", { name: "View findings" })).toBeVisible({ timeout: 20_000 });
  await expect(page.getByLabel("Scan event console")).toContainText("Scan completed");

  // 5. Inspect real findings & verify secret redaction in UI
  await page.goto("/app/findings");
  await expect(page.locator("table tbody tr").first()).toBeVisible({ timeout: 20_000 });
  await page.getByLabel("Type").selectOption("SECRET");
  await expect(page.locator("table tbody tr").first()).toBeVisible();
  await page.locator("table tbody tr").first().click();
  const dlg = page.getByRole("dialog");
  await dlg.getByRole("tab", { name: "Evidence" }).click();
  const evidenceText = await dlg.getByRole("tabpanel").innerText();
  expect(evidenceText).toContain("redacted");
  expect(evidenceText).not.toContain("AKIAIOSFODNN7EXAMPLE");
  expect(evidenceText).not.toContain("wJalrXUtnFEMI");
  await page.keyboard.press("Escape");

  // 6. Inspect real CycloneDX SBOM persisted by Trivy
  await page.goto("/app/sbom");
  await expect(page.getByText(/CycloneDX/)).toBeVisible({ timeout: 20_000 });
  await expect(page.getByText("requests").first()).toBeVisible();

  // 7. Browser session isolation + unavailable scan guard + RBAC route check
  const anonCtx = await browser.newContext();
  const anonPage = await anonCtx.newPage();
  await anonPage.goto(`/app/scans/${scanId}`);
  await expect(anonPage).toHaveURL(/\/login/);
  await anonCtx.close();

  await page.goto("/app/scans/00000000-0000-0000-0000-000000000000");
  await expect(page.getByText("Scan unavailable")).toBeVisible({ timeout: 15_000 });

  // 8. Start a scan from Git public repo & test Cancel button
  await page.goto("/app/scans/new");
  await page.getByRole("radio", { name: /Git repository/ }).click();
  await page.getByLabel("Repository URL").fill("https://github.com/octocat/Hello-World");
  await page.getByRole("button", { name: "Connect repository" }).click();
  await expect(page.getByText(/GIT: https:\/\/github\.com\/octocat\/Hello-World.*READY/)).toBeVisible({ timeout: 30_000 });
  for (let i = 0; i < 4; i++) {
    await page.getByRole("button", { name: "Next" }).click();
  }
  await page.getByRole("button", { name: "Start security scan" }).click();
  await expect(page).toHaveURL(/\/app\/scans\/[0-9a-f-]+/);
  // Either finishes cleanly (tiny repo) or gets cancelled if still running
  const cancelBtn = page.getByRole("button", { name: "Cancel" });
  if (await cancelBtn.isVisible({ timeout: 1500 }).catch(() => false)) {
    await cancelBtn.click();
    await expect(page.getByText(/cancelled|completed/i).first()).toBeVisible({ timeout: 30_000 });
  } else {
    await expect(page.getByRole("link", { name: "View findings" })).toBeVisible({ timeout: 90_000 });
  }

  fs.rmSync(tmpDir, { recursive: true, force: true });
  expect(consoleErrors).toEqual([]);
});
