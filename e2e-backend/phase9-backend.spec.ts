import { test, expect } from "@playwright/test";
import crypto from "node:crypto";

/**
 * Phase 9 live full-stack Playwright E2E suite:
 * Requires PostgreSQL (Flyway V1-V9), Spring Boot (:8080), scanner-runner (:8091), and Vite (:5173).
 */
test("Phase 9 live backend workflow: RBAC -> CI integration -> one-time machine token -> HMAC webhook ping -> auth isolation -> notifications", async ({
  page,
  browser,
}) => {
  const unique = Date.now().toString();
  const pageErrors: string[] = [];
  const serverErrors: string[] = [];
  page.on("pageerror", (err) => pageErrors.push(err.message));
  page.on("response", (res) => {
    if (res.status() >= 500) serverErrors.push(`${res.status()} ${res.url()}`);
  });

  // 1. Self-registered Developer cannot see CI/CD integration management controls
  const devEmail = `p9-dev-${unique}@example.com`;
  await page.goto("/register");
  await page.getByLabel("Name").fill("Phase9 Dev");
  await page.getByLabel("Email").fill(devEmail);
  await page.getByLabel("Password", { exact: true }).fill("StrongP9Pass!2026");
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page).toHaveURL(/\/app\/dashboard/);

  await page.goto("/app/cicd");
  await expect(page.getByRole("heading", { name: "CI/CD Automation & Source Gate" })).toBeVisible({ timeout: 15_000 });
  await expect(page.getByRole("button", { name: "New CI Integration" })).toHaveCount(0);

  // 2. Administrator context: create project & live CI/CD integration
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  adminPage.on("pageerror", (err) => pageErrors.push(err.message));
  adminPage.on("response", (res) => {
    if (res.status() >= 500) serverErrors.push(`${res.status()} ${res.url()}`);
  });

  const adminEmail = process.env.E2E_ADMIN_EMAIL ?? "p8-admin@example.com";
  const adminPass = process.env.E2E_ADMIN_PASSWORD ?? "StrongP8Admin!2026";
  await adminPage.goto("/login");
  await adminPage.getByLabel("Email").fill(adminEmail);
  await adminPage.getByLabel("Password", { exact: true }).fill(adminPass);
  await adminPage.getByRole("button", { name: "Sign in" }).click();
  await expect(adminPage).toHaveURL(/\/app\/dashboard/, { timeout: 15_000 });

  const projName = `p9-cicd-app-${unique}`;
  await adminPage.goto("/app/projects/new");
  await adminPage.getByLabel("Project name").fill(projName);
  await adminPage.getByLabel("Technology").fill("Java / Docker");
  await adminPage.getByRole("button", { name: /Create/ }).click();
  await expect(adminPage).toHaveURL(/\/app\/projects/);

  const projectsResp = await adminPage.request.get("http://localhost:5173/api/v1/projects");
  const projectsJson = (await projectsResp.json()) as { id: string; name: string }[];
  const projectAId = (projectsJson.find((p) => p.name === projName) ?? projectsJson[0]).id;

  await adminPage.goto("/app/cicd");
  await expect(adminPage.getByRole("heading", { name: "CI/CD Automation & Source Gate" })).toBeVisible();
  await adminPage.getByRole("button", { name: "New CI Integration" }).click();

  await adminPage.locator("#ci-proj").selectOption(projectAId);
  await adminPage.locator("#ci-name").fill(`gh-e2e-${unique}`);
  await adminPage.locator("#ci-url").fill(`https://github.com/acme-e2e/service-${unique}`);
  await adminPage.getByRole("button", { name: "Create Integration" }).click();
  await expect(adminPage.getByRole("heading", { name: `gh-e2e-${unique}`, exact: true })).toBeVisible({ timeout: 15_000 });

  // Panel opens automatically upon creation with one-time credential & webhook controls ready
  await expect(adminPage.getByRole("heading", { name: new RegExp(`Credentials & Webhook.*gh-e2e-${unique}`) })).toBeVisible();
  await adminPage.getByRole("button", { name: "Generate Scoped Token" }).click();
  const tokenEl = adminPage.getByTestId("one-time-machine-token");
  await expect(tokenEl).toBeVisible();
  const plaintextToken = (await tokenEl.textContent())?.trim() ?? "";
  expect(plaintextToken.startsWith("dsp_m_dsc_")).toBe(true);
  await adminPage.getByRole("button", { name: /Dismiss & Clear/i }).click();
  await expect(tokenEl).toHaveCount(0);

  // Configure GitHub webhook secret and verify real signed ping via backend proxy
  const whSecret = `whsec-p9-e2e-${unique}-entropy`;
  await adminPage.locator("#wh-secret").fill(whSecret);
  await adminPage.getByRole("button", { name: "Save Webhook Secret" }).click();
  await expect(adminPage.getByText(/Webhook HMAC secret encrypted and saved/i)).toBeVisible();

  const integrationsJson = (await (await adminPage.request.get("http://localhost:5173/api/v1/integrations")).json()) as {
    id: string;
    integrationName: string;
  }[];
  const createdInt = integrationsJson.find((i) => i.integrationName === `gh-e2e-${unique}`);
  expect(createdInt).toBeTruthy();

  const pingBody = JSON.stringify({ zen: "Fail closed cleanly", repository: { full_name: `acme-e2e/service-${unique}` } });
  const sig = "sha256=" + crypto.createHmac("sha256", whSecret).update(pingBody).digest("hex");

  const pingRes = await adminPage.request.post(`http://localhost:5173/api/v1/webhooks/github/${createdInt!.id}`, {
    headers: {
      "Content-Type": "application/json",
      "X-GitHub-Event": "ping",
      "X-GitHub-Delivery": `e2e-ping-${unique}`,
      "X-Hub-Signature-256": sig,
    },
    data: pingBody,
  });
  expect(pingRes.status()).toBe(200);
  expect((await pingRes.json()).status).toBe("VERIFIED_PING");

  // Browser session cookies cannot invoke /api/v1/ci/** (strictly isolated machine chain)
  const cookieReject = await adminPage.request.get("http://localhost:5173/api/v1/ci/pipelines/00000000-0000-0000-0000-000000000001");
  expect(cookieReject.status()).toBe(401);

  // Check Notifications page loads persisted real alerts cleanly without mock banner
  await adminPage.goto("/app/notifications");
  await expect(adminPage.getByRole("heading", { name: "Notifications" })).toBeVisible();
  await expect(adminPage.getByText("CI credential created").first()).toBeVisible({ timeout: 10_000 });
  await expect(adminPage.getByText(/MOCK DATA/)).toHaveCount(0);

  await adminCtx.close();
  expect(pageErrors).toEqual([]);
  expect(serverErrors).toEqual([]);
});
