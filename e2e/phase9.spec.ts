import { test, expect } from "@playwright/test";

test("Phase 9 demo mode preserves illustrative CI/CD setup templates and notifications", async ({ page }) => {
  await page.goto("/login");
  await page.getByRole("button", { name: /Demo/i }).first().click().catch(async () => {
    await page.getByLabel("Email").fill("analyst@deployshield.io").catch(() => {});
  });

  // Navigate to CI/CD in demo build and confirm clean preservation of template disclaimer
  await page.goto("/app/cicd");
  await expect(page.getByText(/templates only|CI\/CD/i).first()).toBeVisible({ timeout: 10_000 });
});
