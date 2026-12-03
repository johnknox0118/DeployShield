import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";

/**
 * Repeatable Playwright Phase 4 backend-mode integration suite.
 * Requires PostgreSQL, Spring Boot backend (:8080), scanner-runner (:8091), and Vite with VITE_USE_BACKEND=true (:5173).
 */
test("Phase 4 live backend workflow: rev1 & rev2 scans, CVE intelligence, SBOM explorer, Cytoscape graph, scan diff, dashboard analytics, theme & isolation", async ({ page, browser }) => {
  const unique = Date.now().toString();
  const pageErrors: string[] = [];
  const serverErrors: string[] = [];
  page.on("pageerror", (err) => pageErrors.push(err.message));
  page.on("response", (res) => {
    if (res.status() >= 500) {
      serverErrors.push(`${res.status()} ${res.url()}`);
    }
  });

  const execFileSync = (await import("node:child_process")).execFileSync;
  const tmpDir = fs.mkdtempSync(path.join(process.cwd(), "test-results", "p4-e2e-"));
  const zipRev1 = path.join(tmpDir, "rev1.zip");
  const zipRev2 = path.join(tmpDir, "rev2.zip");
  execFileSync("powershell", [
    "-NoProfile",
    "-Command",
    `Compress-Archive -Path '${path.join(process.cwd(), "test-projects", "comparison-rev1")}\\*' -DestinationPath '${zipRev1}' -Force`,
  ]);
  execFileSync("powershell", [
    "-NoProfile",
    "-Command",
    `Compress-Archive -Path '${path.join(process.cwd(), "test-projects", "comparison-rev2")}\\*' -DestinationPath '${zipRev2}' -Force`,
  ]);

  // 1. Register Tenant A user
  const userA = `p4-e2e-${unique}@example.com`;
  await page.goto("/register");
  await page.getByLabel("Name").fill("Phase4 Analyst");
  await page.getByLabel("Email").fill(userA);
  await page.getByLabel("Password", { exact: true }).fill("StrongP4Pass!2026");
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page).toHaveURL(/\/app\/dashboard/);

  // 2. Create Project
  const projName = `p4-maven-${unique}`;
  await page.goto("/app/projects/new");
  await page.getByLabel("Project name").fill(projName);
  await page.getByLabel("Technology").fill("Java / Maven");
  await page.getByRole("button", { name: /Create/ }).click();
  await expect(page).toHaveURL(/\/app\/projects/);

  // 3. Scan rev1
  await page.goto("/app/scans/new");
  await page.getByLabel("ZIP file").setInputFiles(zipRev1);
  await page.getByRole("button", { name: "Attach ZIP" }).click();
  await expect(page.getByText(/· READY/)).toBeVisible({ timeout: 30_000 });
  for (let i = 0; i < 4; i++) await page.getByRole("button", { name: "Next" }).click();
  await expect(page.getByText(/Connected \(Trivy v/)).toBeVisible({ timeout: 20_000 });
  await page.getByRole("button", { name: "Start security scan" }).click();
  await expect(page.getByRole("link", { name: "View findings" })).toBeVisible({ timeout: 120_000 });

  // 4. Scan rev2
  await page.goto("/app/scans/new");
  await page.getByLabel("ZIP file").setInputFiles(zipRev2);
  await page.getByRole("button", { name: "Attach ZIP" }).click();
  await expect(page.getByText(/· READY/)).toBeVisible({ timeout: 30_000 });
  for (let i = 0; i < 4; i++) await page.getByRole("button", { name: "Next" }).click();
  await page.getByRole("button", { name: "Start security scan" }).click();
  await expect(page.getByRole("link", { name: "View findings" })).toBeVisible({ timeout: 120_000 });

  // 5. Dashboard Live Supply-Chain Analytics
  await page.goto("/app/dashboard");
  await expect(page.getByText("Severity Distribution")).toBeVisible({ timeout: 20_000 });
  await expect(page.getByText("SBOM Components")).toBeVisible();

  // 6. Findings Intelligence Tab
  await page.goto("/app/findings");
  await expect(page.locator("table tbody tr").first()).toBeVisible({ timeout: 20_000 });
  await page.locator("table tbody tr").first().click();
  const dlg = page.getByRole("dialog");
  await dlg.getByRole("tab", { name: "Intelligence" }).click();
  await expect(dlg.getByText(/Severity Comparison/i)).toBeVisible({ timeout: 15_000 });
  await expect(dlg.getByText(/CISA KEV Catalog Status/i)).toBeVisible();
  await page.keyboard.press("Escape");

  // 7. SBOM Explorer, Download, Component Detail Drawer
  await page.goto("/app/sbom");
  await expect(page.getByRole("button", { name: "Export CycloneDX JSON" })).toBeEnabled({ timeout: 20_000 });
  await expect(page.getByText("guava").first()).toBeVisible({ timeout: 15_000 });
  await page.locator("table tbody tr").first().click();
  await expect(page.getByRole("dialog")).toContainText("Ecosystem");
  await page.keyboard.press("Escape");

  // 8. Cytoscape Software Dependency Graph
  await page.goto("/app/dependencies");
  await expect(page.getByRole("region", { name: "Interactive software dependency graph" })).toBeVisible({ timeout: 20_000 });
  await expect(page.getByRole("button", { name: "Zoom in dependency graph" })).toBeVisible();

  // 9. Deterministic Scan Comparison + Theme Toggle
  await page.goto("/app/history");
  await expect(page.getByText("Compare Scans")).toBeVisible({ timeout: 20_000 });
  await expect(page.getByText("Persistent findings")).toBeVisible({ timeout: 20_000 });

  // Theme light/dark check
  const themeBtn = page.getByRole("button", { name: /Theme:/ });
  await themeBtn.click();
  await themeBtn.click();

  // 10. Cross-tenant isolation check via fresh BrowserContext
  const ctxB = await browser.newContext();
  const pageB = await ctxB.newPage();
  await pageB.goto("/register");
  await pageB.getByLabel("Name").fill("Outsider B");
  await pageB.getByLabel("Email").fill(`p4-out-${unique}@example.com`);
  await pageB.getByLabel("Password", { exact: true }).fill("StrongP4Pass!2026");
  await pageB.getByRole("button", { name: "Create account" }).click();
  await expect(pageB).toHaveURL(/\/app\/dashboard/);
  await pageB.goto("/app/sbom");
  await expect(pageB.getByText(/No SBOM generated yet|No projects/i)).toBeVisible({ timeout: 15_000 });
  await pageB.goto("/app/projects");
  await expect(pageB.getByText(projName)).toHaveCount(0);
  await ctxB.close();

  expect(pageErrors).toEqual([]);
  expect(serverErrors).toEqual([]);
  fs.rmSync(tmpDir, { recursive: true, force: true });
});
