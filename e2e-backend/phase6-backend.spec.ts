import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";

/**
 * Repeatable Playwright Phase 6 live backend E2E verification suite.
 * Requires PostgreSQL (Flyway V1-V6), Spring Boot (:8080), scanner-runner (:8091), and Vite (:5173).
 */
test("Phase 6 live backend workflow: scan -> automatic security graph -> path explorer -> node evidence -> regenerate -> compare -> dashboard -> tenant isolation", async ({ page, browser }) => {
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
  const tmpDir = fs.mkdtempSync(path.join(process.cwd(), "test-results", "p6-e2e-"));
  const zipCompose = path.join(tmpDir, "graph-compose-privileged-mounts.zip");
  execFileSync("powershell", [
    "-NoProfile",
    "-Command",
    `Compress-Archive -Path '${path.join(process.cwd(), "test-projects", "graph-compose-privileged-mounts")}\\*' -DestinationPath '${zipCompose}' -Force`,
  ]);

  // 1. Register Organization A user
  const userA = `p6-e2e-${unique}@example.com`;
  await page.goto("/register");
  await page.getByLabel("Name").fill("Phase6 Architect");
  await page.getByLabel("Email").fill(userA);
  await page.getByLabel("Password", { exact: true }).fill("StrongP6Pass!2026");
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page).toHaveURL(/\/app\/dashboard/);

  // 2. Create project
  const projName = `p6-compose-stack-${unique}`;
  await page.goto("/app/projects/new");
  await page.getByLabel("Project name").fill(projName);
  await page.getByLabel("Technology").fill("Docker Compose");
  await page.getByRole("button", { name: /Create/ }).click();
  await expect(page).toHaveURL(/\/app\/projects/);

  // 3. Upload Compose + Dockerfile fixture and execute full real Trivy + DCRS + Phase 6 Graph scan
  await page.goto("/app/scans/new");
  await page.getByLabel("ZIP file").setInputFiles(zipCompose);
  await page.getByRole("button", { name: "Attach ZIP" }).click();
  await expect(page.getByText(/· READY/)).toBeVisible({ timeout: 30_000 });
  for (let i = 0; i < 4; i++) await page.getByRole("button", { name: "Next" }).click();
  await expect(page.getByText(/Connected \(Trivy v/)).toBeVisible({ timeout: 20_000 });
  await page.getByRole("button", { name: "Start security scan" }).click();
  await expect(page.getByRole("link", { name: "View findings" })).toBeVisible({ timeout: 120_000 });

  const projectsResp = await page.request.get("http://localhost:5173/api/v1/projects");
  const projectsJson = await projectsResp.json();
  const projectAId = projectsJson[0].id as string;

  // 4. Verify live Dashboard Security Graph & Paths card
  await page.goto("/app/dashboard");
  await expect(page.getByRole("heading", { name: "Security Graph & Paths" })).toBeVisible({ timeout: 20_000 });
  await expect(page.getByText("Nodes / Directed Edges")).toBeVisible();

  // 5. Open Security Relationship Graph UI
  await page.goto("/app/graph");
  await expect(page.getByRole("heading", { name: "Security Relationship Graph" })).toBeVisible({ timeout: 20_000 });
  await expect(page.getByText(/Static Analysis Boundary:/)).toBeVisible();
  await expect(page.getByText("Potential Path Explorer")).toBeVisible();

  // Highlight top potential path
  const firstPathBtn = page.getByRole("list", { name: "Potential security paths" }).locator("button").first();
  await expect(firstPathBtn).toBeVisible({ timeout: 15_000 });
  await firstPathBtn.click();
  await expect(page.getByText(/Priority Rationale \(pp-v1\.0\):/)).toBeVisible();

  // Inspect Node Evidence Drawer via accessible Node Index
  const firstNodeBtn = page.getByRole("list", { name: "Select a node" }).locator("button").first();
  await firstNodeBtn.click();
  const drawer = page.getByRole("dialog");
  await expect(drawer.getByText("Supporting Evidence")).toBeVisible({ timeout: 15_000 });
  await drawer.getByRole("button", { name: "Close" }).click();

  // 6. Regenerate Graph Snapshot -> Compare Snapshot #1 vs #2
  await page.getByRole("button", { name: "Regenerate Graph" }).click();
  await expect(page.getByRole("button", { name: "Compare Snapshots" })).toBeVisible({ timeout: 25_000 });
  await page.getByRole("button", { name: "Compare Snapshots" }).click();
  await expect(page.getByText(/Snapshot Comparison \(Immutable Baseline vs Target\)/)).toBeVisible({ timeout: 15_000 });
  await expect(page.getByText("No Longer Identified")).toBeVisible();

  // 7. Toggle Dark & Light Theme
  const themeBtn = page.locator('header button[aria-label^="Theme:"]');
  await themeBtn.click();
  await themeBtn.click();
  await expect(page.locator("header")).toBeVisible();

  // 8. Cross-organization tenant isolation verification
  const ctxB = await browser.newContext();
  const pageB = await ctxB.newPage();
  const userB = `p6-orgb-${unique}@example.com`;
  await pageB.goto("/register");
  await pageB.getByLabel("Name").fill("Tenant B Graph User");
  await pageB.getByLabel("Email").fill(userB);
  await pageB.getByLabel("Password", { exact: true }).fill("StrongP6Pass!2026");
  await pageB.getByRole("button", { name: "Create account" }).click();
  await expect(pageB).toHaveURL(/\/app\/dashboard/);

  const crossGraph = await pageB.request.get(`http://localhost:5173/api/v1/projects/${projectAId}/security-graph`);
  expect([403, 404]).toContain(crossGraph.status());
  const crossRegen = await pageB.request.post(`http://localhost:5173/api/v1/projects/${projectAId}/security-graph/regenerate`);
  expect([403, 404]).toContain(crossRegen.status());
  await ctxB.close();

  fs.rmSync(tmpDir, { recursive: true, force: true });
  expect(pageErrors).toEqual([]);
  expect(serverErrors).toEqual([]);
});
