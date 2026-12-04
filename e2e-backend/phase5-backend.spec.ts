import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";

/**
 * Repeatable Playwright Phase 5 live backend E2E verification suite.
 * Requires PostgreSQL (Flyway V1-V5), Spring Boot (:8080), scanner-runner (:8091), and Vite (:5173).
 */
test("Phase 5 live backend workflow: scan static context extraction, DCRS prioritization, factor breakdown, asset context update & reassessment, run history, theme & tenant isolation", async ({ page, browser }) => {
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
  const tmpDir = fs.mkdtempSync(path.join(process.cwd(), "test-results", "p5-e2e-"));
  const zipPublic = path.join(tmpDir, "risk-moderate-kev-public.zip");
  execFileSync("powershell", [
    "-NoProfile",
    "-Command",
    `Compress-Archive -Path '${path.join(process.cwd(), "test-projects", "risk-moderate-kev-public")}\\*' -DestinationPath '${zipPublic}' -Force`,
  ]);

  // 1. Register Organization A user
  const userA = `p5-e2e-${unique}@example.com`;
  await page.goto("/register");
  await page.getByLabel("Name").fill("Phase5 Lead");
  await page.getByLabel("Email").fill(userA);
  await page.getByLabel("Password", { exact: true }).fill("StrongP5Pass!2026");
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page).toHaveURL(/\/app\/dashboard/);

  // 2. Create project
  const projName = `p5-gateway-${unique}`;
  await page.goto("/app/projects/new");
  await page.getByLabel("Project name").fill(projName);
  await page.getByLabel("Technology").fill("Node / Kubernetes");
  await page.getByRole("button", { name: /Create/ }).click();
  await expect(page).toHaveURL(/\/app\/projects/);

  // 3. Upload fixture and run full scan (Vulnerabilities, Misconfigurations, SBOM -> triggers Phase 5 DCRS evaluation)
  await page.goto("/app/scans/new");
  await page.getByLabel("ZIP file").setInputFiles(zipPublic);
  await page.getByRole("button", { name: "Attach ZIP" }).click();
  await expect(page.getByText(/· READY/)).toBeVisible({ timeout: 30_000 });
  for (let i = 0; i < 4; i++) await page.getByRole("button", { name: "Next" }).click();
  await expect(page.getByText(/Connected \(Trivy v/)).toBeVisible({ timeout: 20_000 });
  await page.getByRole("button", { name: "Start security scan" }).click();
  await expect(page.getByRole("link", { name: "View findings" })).toBeVisible({ timeout: 120_000 });

  // Capture project ID from page or API for cross-org isolation test
  const projectsResp = await page.request.get("http://localhost:5173/api/v1/projects");
  const projectsJson = await projectsResp.json();
  const projectAId = projectsJson[0].id as string;

  // 4. Open Contextual Risk Dashboard
  await page.goto("/app/risk");
  await expect(page.getByRole("heading", { name: "Contextual Risk Intelligence" })).toBeVisible({ timeout: 20_000 });
  await expect(page.getByText("Project Risk Index (Tail-Weighted)")).toBeVisible();
  await expect(page.getByText(/default-research-v1/).first()).toBeVisible();
  await expect(page.getByText(/Unconfigured \(UNKNOWN\)/).first()).toBeVisible();

  // Inspect Breakdown Drawer for top prioritized finding
  const inspectButtons = page.getByRole("button", { name: "Inspect Breakdown" });
  await expect(inspectButtons.first()).toBeVisible({ timeout: 15_000 });
  await inspectButtons.first().click();
  const drawer = page.getByRole("dialog");
  await expect(drawer.getByText("8-Factor Evaluation & Provenance")).toBeVisible({ timeout: 15_000 });
  await expect(drawer.getByText("Deployment Exposure").first()).toBeVisible();
  await drawer.getByRole("button", { name: "Close" }).click();

  // 5. Configure Authorized Asset Context & Reassess -> Verify Run History adds immutable run #2
  await page.getByRole("button", { name: "Configure" }).click();
  await page.getByLabel("Environment Tier").selectOption("PRODUCTION");
  await page.getByLabel("Business Criticality").selectOption("CRITICAL");
  await page.getByLabel("Data Sensitivity").selectOption("RESTRICTED");
  await page.getByLabel("Service Tier").selectOption("TIER_1");
  await page.getByLabel("Justification / Owner Approval Note").fill("Customer payment gateway Kubernetes stack");
  await page.getByRole("button", { name: "Save & Reassess Risk" }).click();

  await expect(page.getByText("Asset context updated and contextual risk reassessed.")).toBeVisible({ timeout: 20_000 });
  await expect(page.getByText(/PRODUCTION · CRITICAL/)).toBeVisible();
  await expect(page.getByText("Contextual Evaluation Run History")).toBeVisible();
  await expect(page.getByText("MANUAL_REASSESS").first()).toBeVisible();
  await expect(page.getByText("INITIAL_SCAN").first()).toBeVisible();

  // 6. Inspect Findings Context Tab in real backend mode
  await page.goto("/app/findings");
  await expect(page.locator("table tbody tr").first()).toBeVisible({ timeout: 20_000 });
  await page.locator("table tbody tr").first().click();
  const fDlg = page.getByRole("dialog");
  await fDlg.getByRole("tab", { name: "Context" }).click();
  await expect(fDlg.getByText("8-Factor Evaluation & Provenance")).toBeVisible({ timeout: 15_000 });
  await fDlg.getByRole("button", { name: "Close" }).click();

  // 7. Toggle Dark & Light Theme
  const themeBtn = page.locator('header button[aria-label^="Theme:"]');
  await themeBtn.click();
  await themeBtn.click();
  await expect(page.locator("header")).toBeVisible();

  // 8. Cross-organization tenant isolation verification
  const ctxB = await browser.newContext();
  const pageB = await ctxB.newPage();
  const userB = `p5-orgb-${unique}@example.com`;
  await pageB.goto("/register");
  await pageB.getByLabel("Name").fill("Tenant B User");
  await pageB.getByLabel("Email").fill(userB);
  await pageB.getByLabel("Password", { exact: true }).fill("StrongP5Pass!2026");
  await pageB.getByRole("button", { name: "Create account" }).click();
  await expect(pageB).toHaveURL(/\/app\/dashboard/);

  const crossSummary = await pageB.request.get(`http://localhost:5173/api/v1/projects/${projectAId}/risk/summary`);
  expect([403, 404]).toContain(crossSummary.status());
  const crossPutCtx = await pageB.request.put(`http://localhost:5173/api/v1/projects/${projectAId}/asset-context`, {
    data: { environmentTier: "PRODUCTION", businessCriticality: "CRITICAL", dataSensitivity: "RESTRICTED", serviceImportance: "TIER_1" },
  });
  expect([403, 404]).toContain(crossPutCtx.status());
  await ctxB.close();

  fs.rmSync(tmpDir, { recursive: true, force: true });
  expect(pageErrors).toEqual([]);
  expect(serverErrors).toEqual([]);
});
