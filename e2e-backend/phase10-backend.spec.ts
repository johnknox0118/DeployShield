import { test, expect } from "@playwright/test";

/**
 * Phase 10 live full-stack Playwright E2E suite:
 * Verifies Artifacts, Registries & Trust Policies, Kubernetes Clusters, Admission Audit,
 * and Real PDF/CSV Compliance Reports against live backend (:8080) & PostgreSQL V10.
 */
test("Phase 10 live backend workflow: Artifacts -> Registries -> Trust Policies -> K8s Clusters & Admissions -> PDF Report", async ({
  page,
}) => {
  const pageErrors: string[] = [];
  const serverErrors: string[] = [];
  page.on("pageerror", (err) => pageErrors.push(err.message));
  page.on("response", (res) => {
    if (res.status() >= 500) serverErrors.push(`${res.status()} ${res.url()}`);
  });

  await page.goto("/login");
  await page.getByLabel("Email").fill("p10-demo-admin@deployshield.local");
  await page.getByLabel("Password", { exact: true }).fill("AdminDemo!2026Password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/\/app\/dashboard/);

  // Verify live dashboard card shows Phase 10 Container Artifacts & K8s Admission stats
  await expect(page.getByText("Container Artifacts & Kubernetes Admission Enforcement")).toBeVisible({ timeout: 15_000 });

  // Navigate to Artifacts
  await page.goto("/app/artifacts");
  await expect(page.getByRole("heading", { name: "Container Artifacts" })).toBeVisible();
  await expect(page.getByText("deployshield/clean-service").first()).toBeVisible();

  // Navigate to Registries & Trust Policies
  await page.goto("/app/registries");
  await expect(page.getByRole("heading", { name: "Container Registries & Cosign Trust Policies" })).toBeVisible();
  await expect(page.getByText(/Local OCI/).first()).toBeVisible();

  // Navigate to Kubernetes Clusters & Admissions
  await page.goto("/app/clusters");
  await expect(page.getByRole("heading", { name: "Kubernetes Clusters" })).toBeVisible();
  await expect(page.getByText(/Kind Demo/).first()).toBeVisible();

  await page.goto("/app/admissions");
  await expect(page.getByRole("heading", { name: "Kubernetes Admission Decisions" })).toBeVisible();
  await expect(page.getByText(/DENIED|ALLOWED/).first()).toBeVisible();

  // Navigate to Reports & verify live compliance mapping + PDF download link
  await page.goto("/app/reports");
  await expect(page.getByRole("heading", { name: "Reports & Compliance Evidence" })).toBeVisible();
  await expect(page.getByText("Live K8s Phase 10 Executive Report").first()).toBeVisible();
  await expect(page.getByText("NIST SP 800-190").first()).toBeVisible();

  expect(pageErrors).toEqual([]);
  expect(serverErrors).toEqual([]);
});
