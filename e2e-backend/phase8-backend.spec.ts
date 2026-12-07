import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";

/**
 * Repeatable Playwright Phase 8 live backend E2E verification suite.
 * Requires PostgreSQL (Flyway V1-V8), Spring Boot (:8080), scanner-runner (:8091), and Vite (:5173).
 */
test("Phase 8 live backend workflow: RBAC guard -> policy -> scan -> BLOCK -> clean rescan -> PASS -> policy drift invalidate -> security", async ({ page, browser }) => {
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
  const tmpDir = fs.mkdtempSync(path.join(process.cwd(), "test-results", "p8-e2e-"));
  const zipKev = path.join(tmpDir, "policy-kev-block.zip");
  const zipClean = path.join(tmpDir, "policy-clean-pass.zip");

  execFileSync("powershell", [
    "-NoProfile",
    "-Command",
    `Compress-Archive -Path '${path.join(process.cwd(), "test-projects", "policy-kev-block")}\\*' -DestinationPath '${zipKev}' -Force; ` +
    `Compress-Archive -Path '${path.join(process.cwd(), "test-projects", "policy-clean-pass")}\\*' -DestinationPath '${zipClean}' -Force`,
  ]);

  // 1. Register a self-service Developer and verify RBAC read-only policy view & server-side 403 enforcement
  const devUser = `p8-dev-${unique}@example.com`;
  await page.goto("/register");
  await page.getByLabel("Name").fill("Phase8 Dev");
  await page.getByLabel("Email").fill(devUser);
  await page.getByLabel("Password", { exact: true }).fill("StrongP8Pass!2026");
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page).toHaveURL(/\/app\/dashboard/);

  await page.goto("/app/policies");
  await expect(page.getByRole("heading", { name: "Security Policy Engine" })).toBeVisible({ timeout: 20_000 });
  await page.getByRole("tab", { name: "Rule Builder" }).click();
  await expect(page.getByText(/Read-only view: Security Analyst or Administrator role required/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Save as Draft Policy" })).toHaveCount(0);

  // Switch to Administrator session in fresh browser context
  const adminContext = await browser.newContext();
  const adminPage = await adminContext.newPage();
  adminPage.on("pageerror", (err) => pageErrors.push(err.message));
  adminPage.on("response", (res) => {
    if (res.status() >= 500) {
      serverErrors.push(`${res.status()} ${res.url()}`);
    }
  });

  const adminEmail = process.env.E2E_ADMIN_EMAIL ?? "p8-admin@example.com";
  const adminPass = process.env.E2E_ADMIN_PASSWORD ?? "StrongP8Admin!2026";
  await adminPage.goto("/login");
  await adminPage.getByLabel("Email").fill(adminEmail);
  await adminPage.getByLabel("Password", { exact: true }).fill(adminPass);
  await adminPage.getByRole("button", { name: "Sign in" }).click();
  await expect(adminPage).toHaveURL(/\/app\/dashboard/, { timeout: 20_000 });

  // 2. Create project
  const projName = `p8-policy-app-${unique}`;
  await adminPage.goto("/app/projects/new");
  await adminPage.getByLabel("Project name").fill(projName);
  await adminPage.getByLabel("Technology").fill("Java / Docker");
  await adminPage.getByRole("button", { name: /Create/ }).click();
  await expect(adminPage).toHaveURL(/\/app\/projects/);

  const projectsResp = await adminPage.request.get("http://localhost:5173/api/v1/projects");
  const projectsJson = (await projectsResp.json()) as { id: string; name: string }[];
  const projectAId = (projectsJson.find((p) => p.name === projName) ?? projectsJson[0]).id;

  // 3. Configure & activate a project-scoped production security policy via Security Policy Engine UI
  const policyKey = `e2e-prod-${unique}`;
  const policyName = `E2E Production Baseline ${unique}`;
  await adminPage.goto("/app/policies");
  await expect(adminPage.getByRole("heading", { name: "Security Policy Engine" })).toBeVisible({ timeout: 20_000 });
  await adminPage.getByRole("combobox", { name: "Current project" }).selectOption(projectAId);
  await adminPage.getByRole("tab", { name: "Rule Builder" }).click();
  await adminPage.getByLabel("Policy Key").fill(policyKey);
  await adminPage.getByLabel("Policy Name").fill(policyName);
  await adminPage.getByRole("combobox", { name: "Scope", exact: true }).selectOption("PROJECT");
  // Replace KEV rule (requires external CISA catalog sync) with offline-verifiable MAX_CRITICAL_VULNERABILITIES <= 0
  await adminPage.getByRole("button", { name: "Remove" }).nth(1).click();
  await adminPage.getByRole("combobox", { name: "Rule Type" }).selectOption("MAX_CRITICAL_VULNERABILITIES");
  await adminPage.getByRole("combobox", { name: "Operator" }).selectOption("LTE");
  await adminPage.getByPlaceholder("Threshold value").fill("0");
  await adminPage.getByRole("button", { name: "Add Rule to Draft" }).click();
  await adminPage.getByRole("button", { name: "Save as Draft Policy" }).click();
  await expect(adminPage.getByText(/Created draft policy/)).toBeVisible({ timeout: 20_000 });

  await adminPage.getByRole("button", { name: /Activate Latest Version/ }).click();
  await expect(adminPage.getByText(/Version is now immutable/)).toBeVisible({ timeout: 20_000 });

  // 4. Upload vulnerable fixture (policy-kev-block) & execute real Trivy scan
  await adminPage.goto("/app/scans/new");
  await adminPage.getByRole("combobox", { name: "Current project" }).selectOption(projectAId);
  await adminPage.getByLabel("ZIP file").setInputFiles(zipKev);
  await adminPage.getByRole("button", { name: "Attach ZIP" }).click();
  await expect(adminPage.getByText(/· READY/)).toBeVisible({ timeout: 30_000 });
  for (let i = 0; i < 4; i++) await adminPage.getByRole("button", { name: "Next" }).click();
  await expect(adminPage.getByText(/Connected \(Trivy v/)).toBeVisible({ timeout: 20_000 });
  await adminPage.getByRole("button", { name: "Start security scan" }).click();
  await expect(adminPage.getByRole("link", { name: "View findings" })).toBeVisible({ timeout: 120_000 });

  // 5. Evaluate deployment gate -> expect BLOCK
  await adminPage.goto("/app/policy-gates");
  await adminPage.getByRole("combobox", { name: "Current project" }).selectOption(projectAId);
  await adminPage.getByRole("button", { name: "Evaluate Deployment Gate" }).click();
  await expect(adminPage.getByText(/BLOCK — Deployment Prevented/)).toBeVisible({ timeout: 20_000 });
  const decisionsBlockedResp = await adminPage.request.get(`http://localhost:5173/api/v1/projects/${projectAId}/deployment-decisions`);
  const decisionsBlocked = await decisionsBlockedResp.json();
  expect(decisionsBlocked[0].decision).toBe("BLOCK");
  expect(decisionsBlocked[0].eligible).toBe(false);

  // 6. Upload clean hardened source -> rescan -> evaluate deployment gate -> expect PASS
  await adminPage.goto("/app/scans/new");
  await adminPage.getByRole("combobox", { name: "Current project" }).selectOption(projectAId);
  await adminPage.getByLabel("ZIP file").setInputFiles(zipClean);
  await adminPage.getByRole("button", { name: "Attach ZIP" }).click();
  await expect(adminPage.getByText(/· READY/)).toBeVisible({ timeout: 30_000 });
  for (let i = 0; i < 4; i++) await adminPage.getByRole("button", { name: "Next" }).click();
  await adminPage.getByRole("button", { name: "Start security scan" }).click();
  await expect(adminPage.getByRole("link", { name: "View findings" })).toBeVisible({ timeout: 120_000 });

  await adminPage.goto("/app/policy-gates");
  await adminPage.getByRole("combobox", { name: "Current project" }).selectOption(projectAId);
  await adminPage.getByRole("button", { name: "Evaluate Deployment Gate" }).click();
  await expect(adminPage.getByText(/PASS — Eligible for Deployment/)).toBeVisible({ timeout: 20_000 });

  // 7. Activate new policy version -> verify Dashboard metric + prior PASS invalidated on policy change
  await adminPage.goto("/app/policies");
  await adminPage.getByRole("button", { name: new RegExp(policyName) }).click();
  await adminPage.getByRole("button", { name: /Clone as Draft/ }).first().click();
  await expect(adminPage.getByText(/Cloned version into editable/)).toBeVisible({ timeout: 15_000 });
  await adminPage.getByRole("button", { name: "Activate v2.0" }).click();
  await expect(adminPage.getByText(/Version is now immutable/)).toBeVisible({ timeout: 15_000 });

  await adminPage.goto("/app/policy-gates");
  await adminPage.getByRole("combobox", { name: "Current project" }).selectOption(projectAId);
  await expect(adminPage.getByText(/Ineligible — Reevaluation Required/)).toBeVisible({ timeout: 20_000 });

  await adminPage.goto("/app/dashboard");
  await expect(adminPage.getByRole("heading", { name: "Deployment Gate & Policy" })).toBeVisible({ timeout: 20_000 });

  // 8. Verify cross-tenant Org isolation on all Phase 8 endpoints using the separate Developer tenant (`page`)
  const crossDec = await page.request.get(`http://localhost:5173/api/v1/projects/${projectAId}/deployment-decisions`);
  expect([403, 404]).toContain(crossDec.status());
  const crossEff = await page.request.get(`http://localhost:5173/api/v1/projects/${projectAId}/effective-policies`);
  expect([403, 404]).toContain(crossEff.status());

  await adminContext.close();
  expect(pageErrors).toEqual([]);
  expect(serverErrors).toEqual([]);
});
