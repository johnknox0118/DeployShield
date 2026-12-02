import { test, expect, type Page } from "@playwright/test";

const demo = async (page: Page) => { await page.goto("/login"); await page.getByRole("button", { name: "Enter Demo Workspace" }).click(); await expect(page.getByRole("heading", { name: "Security Dashboard" })).toBeVisible(); };
const zip = { name: "sample.zip", mimeType: "application/zip", buffer: Buffer.from("PK-demo") };

test("A. demo core workflow: project → scan → finding → graph → remediation → gate", async ({ page }) => {
  await demo(page);
  await page.goto("/app/projects/new");
  await page.getByLabel("Project name").fill("e2e-demo"); await page.getByLabel("Technology").fill("Java");
  await page.getByRole("button", { name: "Create demo project" }).click();
  await expect(page.getByRole("link", { name: "e2e-demo" }).first()).toBeVisible();
  await page.goto("/app/scans/new");
  await page.getByLabel("ZIP file").setInputFiles(zip); await page.getByRole("button", { name: "Attach ZIP" }).click();
  await expect(page.getByText(/mock source — nothing was uploaded/)).toBeVisible();
  for (let i = 0; i < 4; i++) await page.getByRole("button", { name: "Next" }).click();
  await page.getByRole("button", { name: "Start demo scan" }).click();
  await expect(page.getByText("Mock stream")).toBeVisible();
  await expect(page.getByRole("link", { name: "View findings" })).toBeVisible({ timeout: 30_000 });
  await page.goto("/app/findings"); await page.getByText("F-1001").first().click(); await expect(page.getByRole("dialog")).toBeVisible(); await page.keyboard.press("Escape");
  await page.goto("/app/graph"); await expect(page.getByRole("table", { name: "Graph relationships" })).toBeVisible();
  await page.goto("/app/remediation"); await page.getByLabel("Simulate").first().check(); await expect(page.getByText(/Estimated demo impact/)).toBeVisible();
  await page.goto("/app/policy-gates"); await expect(page.getByText("FAIL").first()).toBeVisible();
});

test("B. mobile navigation: dialog, Escape closes, focus returns", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 }); await demo(page);
  const trigger = page.getByRole("button", { name: "Open navigation" }); await trigger.click();
  await expect(page.getByRole("dialog", { name: "Navigation menu" })).toBeVisible();
  await page.keyboard.press("Escape"); await expect(page.getByRole("dialog")).toHaveCount(0); await expect(trigger).toBeFocused();
});

test("C. unauthorized admin access is blocked in the UI", async ({ page }) => {
  await demo(page); // demo user is a Security Analyst
  await page.goto("/admin/audit"); await expect(page.getByRole("alert")).toContainText("Administrator role required");
  await page.goto("/admin/users"); await expect(page.getByRole("alert")).toContainText("Administrator role required");
  await page.goto("/app/audit"); await expect(page).toHaveURL(/\/app\/history$/);
});

test("D. ZIP source UI; unavailable targets are disabled", async ({ page }) => {
  await demo(page); await page.goto("/app/scans/new");
  await expect(page.getByRole("radio", { name: /Local folder/ })).toBeDisabled(); await expect(page.getByRole("radio", { name: /Container image/ })).toBeDisabled();
  await expect(page.getByText("Coming after backend support").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Next" })).toBeDisabled(); // no source yet
  await page.getByLabel("ZIP file").setInputFiles(zip); await page.getByRole("button", { name: "Attach ZIP" }).click();
  await expect(page.getByText(/ZIP: sample\.zip/)).toBeVisible(); await expect(page.getByRole("button", { name: "Next" })).toBeEnabled();
});

test("E. Git repository source UI validates the URL", async ({ page }) => {
  await demo(page); await page.goto("/app/scans/new");
  await page.getByRole("radio", { name: /Git repository/ }).click();
  await page.getByLabel("Repository URL").fill("not a url"); await page.getByRole("button", { name: "Connect repository" }).click();
  await expect(page.getByText(/valid URL/)).toBeVisible(); await expect(page.getByRole("button", { name: "Next" })).toBeDisabled();
  await page.getByLabel("Repository URL").fill("https://github.com/example/repo"); await page.getByRole("button", { name: "Connect repository" }).click();
  await expect(page.getByText("GIT: https://github.com/example/repo")).toBeVisible(); await expect(page.getByRole("button", { name: "Next" })).toBeEnabled();
});

test("F. keyboard dialog behaviour: focus trap, Escape, focus restore", async ({ page }) => {
  await demo(page); await page.goto("/app/findings");
  const row = page.getByRole("row", { name: /F-1001/ }); await row.focus(); await page.keyboard.press("Enter");
  const dlg = page.getByRole("dialog"); await expect(dlg).toBeVisible();
  for (let i = 0; i < 25; i++) { await page.keyboard.press("Tab"); expect(await page.evaluate(() => !!document.activeElement?.closest("[role=dialog]"))).toBe(true); }
  await page.keyboard.press("Escape"); await expect(dlg).toHaveCount(0); await expect(row).toBeFocused();
});
