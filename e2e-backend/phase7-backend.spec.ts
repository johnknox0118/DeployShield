import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";

/**
 * Repeatable Playwright Phase 7 live backend E2E verification suite.
 * Requires PostgreSQL (Flyway V1-V7), Spring Boot (:8080), scanner-runner (:8091), and Vite (:5173).
 */
test("Phase 7 live backend workflow: scan -> recommendations -> inspect diff -> what-if sim -> optimize -> plan -> rescan verify -> tenant isolation", async ({ page, browser }) => {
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
  const tmpDir = fs.mkdtempSync(path.join(process.cwd(), "test-results", "p7-e2e-"));
  const zipBase = path.join(tmpDir, "remed-compose-exposure.zip");
  const zipFixed = path.join(tmpDir, "remed-compose-hardened.zip");

  execFileSync("powershell", [
    "-NoProfile",
    "-Command",
    `Compress-Archive -Path '${path.join(process.cwd(), "test-projects", "remed-compose-exposure")}\\*' -DestinationPath '${zipBase}' -Force; ` +
    `Compress-Archive -Path '${path.join(process.cwd(), "test-projects", "remed-compose-hardened")}\\*' -DestinationPath '${zipFixed}' -Force`,
  ]);

  // 1. Register Organization A user
  const userA = `p7-e2e-${unique}@example.com`;
  await page.goto("/register");
  await page.getByLabel("Name").fill("Phase7 Architect");
  await page.getByLabel("Email").fill(userA);
  await page.getByLabel("Password", { exact: true }).fill("StrongP7Pass!2026");
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page).toHaveURL(/\/app\/dashboard/);

  // 2. Create project
  const projName = `p7-remed-stack-${unique}`;
  await page.goto("/app/projects/new");
  await page.getByLabel("Project name").fill(projName);
  await page.getByLabel("Technology").fill("Docker Compose");
  await page.getByRole("button", { name: /Create/ }).click();
  await expect(page).toHaveURL(/\/app\/projects/);

  // 3. Upload vulnerable Compose + Dockerfile baseline and execute real Trivy scan
  await page.goto("/app/scans/new");
  await page.getByLabel("ZIP file").setInputFiles(zipBase);
  await page.getByRole("button", { name: "Attach ZIP" }).click();
  await expect(page.getByText(/· READY/)).toBeVisible({ timeout: 30_000 });
  for (let i = 0; i < 4; i++) await page.getByRole("button", { name: "Next" }).click();
  await expect(page.getByText(/Connected \(Trivy v/)).toBeVisible({ timeout: 20_000 });
  await page.getByRole("button", { name: "Start security scan" }).click();
  await expect(page.getByRole("link", { name: "View findings" })).toBeVisible({ timeout: 120_000 });

  const projectsResp = await page.request.get("http://localhost:5173/api/v1/projects");
  const projectsJson = await projectsResp.json();
  const projectAId = projectsJson[0].id as string;

  // 4. Verify live Dashboard Remediation & Impact card
  await page.goto("/app/dashboard");
  await expect(page.getByRole("heading", { name: "Remediation & Impact" })).toBeVisible({ timeout: 20_000 });

  // 5. Open Phase 7 Remediation & What-If Simulator UI
  await page.goto("/app/remediation");
  await expect(page.getByRole("heading", { name: "Remediation & What-If Simulator" })).toBeVisible({ timeout: 20_000 });
  const inspectButtons = page.getByRole("button", { name: /Inspect Evidence & Diff/ });
  await expect(inspectButtons.first()).toBeVisible({ timeout: 20_000 });

  // Open Detail Drawer & verify read-only evidence + diff preview
  await inspectButtons.first().click();
  const drawer = page.getByRole("dialog");
  await expect(drawer.getByText(/Supporting Evidence/)).toBeVisible({ timeout: 15_000 });
  await drawer.getByRole("button", { name: "Close" }).click();

  // 6. Select first 2 recommendations & run live What-If Simulation
  const checkboxes = page.getByLabel("Select for What-If");
  const cbCount = await checkboxes.count();
  for (let i = 0; i < Math.min(2, cbCount); i++) {
    await checkboxes.nth(i).check();
  }
  await page.getByRole("button", { name: /Simulate Selected/ }).click();
  await expect(page.getByRole("note")).toContainText("Hypothetical What-If Simulation", { timeout: 20_000 });

  // Auto-Optimize Bundle
  await page.getByRole("button", { name: /Auto-Optimize Bundle/ }).click();
  await expect(page.getByText(/Bounded Greedy Optimizer Summary/)).toBeVisible({ timeout: 20_000 });

  // Save as Remediation Plan
  await page.getByLabel("New remediation plan title").fill("Compose Hardening Verification Plan");
  await page.getByRole("button", { name: "Save as Remediation Plan" }).click();
  await expect(page.getByRole("heading", { name: "Compose Hardening Verification Plan" })).toBeVisible({ timeout: 20_000 });

  // 7. Upload hardened Compose + Dockerfile source and run subsequent real scan
  await page.goto("/app/scans/new");
  await page.getByLabel("ZIP file").setInputFiles(zipFixed);
  await page.getByRole("button", { name: "Attach ZIP" }).click();
  await expect(page.getByText(/· READY/)).toBeVisible({ timeout: 30_000 });
  for (let i = 0; i < 4; i++) await page.getByRole("button", { name: "Next" }).click();
  await expect(page.getByText(/Connected \(Trivy v/)).toBeVisible({ timeout: 20_000 });
  await page.getByRole("button", { name: "Start security scan" }).click();
  await expect(page.getByRole("link", { name: "View findings" })).toBeVisible({ timeout: 120_000 });

  // 8. Return to Remediation Plans and execute real rescan verification
  await page.goto("/app/remediation");
  await page.getByRole("tab", { name: "Remediation Plans" }).click();
  await expect(page.getByRole("heading", { name: "Compose Hardening Verification Plan" })).toBeVisible({ timeout: 20_000 });
  await page.getByRole("button", { name: /Verify Against Latest Rescan/ }).click();
  await expect(page.getByText(/Verified ΔRisk:/)).toBeVisible({ timeout: 20_000 });

  // 9. Toggle Light & Dark Theme cleanly
  const themeBtn = page.locator('header button[aria-label^="Theme:"]');
  await themeBtn.click();
  await themeBtn.click();
  await expect(page.locator("header")).toBeVisible();

  // 10. Cross-organization tenant isolation verification
  const ctxB = await browser.newContext();
  const pageB = await ctxB.newPage();
  const userB = `p7-orgb-${unique}@example.com`;
  await pageB.goto("/register");
  await pageB.getByLabel("Name").fill("Tenant B Remed User");
  await pageB.getByLabel("Email").fill(userB);
  await pageB.getByLabel("Password", { exact: true }).fill("StrongP7Pass!2026");
  await pageB.getByRole("button", { name: "Create account" }).click();
  await expect(pageB).toHaveURL(/\/app\/dashboard/);

  const crossRecs = await pageB.request.get(`http://localhost:5173/api/v1/projects/${projectAId}/remediations/recommendations`);
  expect([403, 404]).toContain(crossRecs.status());
  const crossPlans = await pageB.request.get(`http://localhost:5173/api/v1/projects/${projectAId}/remediation-plans`);
  expect([403, 404]).toContain(crossPlans.status());
  await ctxB.close();

  fs.rmSync(tmpDir, { recursive: true, force: true });
  expect(pageErrors).toEqual([]);
  expect(serverErrors).toEqual([]);
});
