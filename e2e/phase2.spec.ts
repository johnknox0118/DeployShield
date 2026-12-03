import { test, expect, type Page } from "@playwright/test";

const seed = (page: Page, role = "Administrator") =>
  page.addInitScript(
    (r) => sessionStorage.setItem("ds-demo-user", JSON.stringify({ id: "t", name: `Demo ${r}`, email: "demo@example.test", role: r, demo: true })),
    role
  );

test("Phase 2 project overview: edit project, attach ZIP/Git sources, delete source, delete project", async ({ page }) => {
  await seed(page, "Administrator");
  await page.goto("/app/projects/new");
  await page.getByLabel("Project name").fill("phase2-e2e");
  await page.getByLabel("Description (optional)").fill("Phase 2 E2E test project");
  await page.getByLabel("Technology").fill("Java / Spring");
  await page.getByRole("button", { name: "Create demo project" }).click();
  await expect(page).toHaveURL(/\/app\/projects$/);
  await page.getByRole("link", { name: "phase2-e2e" }).first().click();
  await expect(page).toHaveURL(/\/app\/projects\/[^/]+\/overview$/);
  await expect(page.getByText("Phase 2 E2E test project")).toBeVisible();

  await page.getByRole("button", { name: "Edit project" }).click();
  const dlg = page.getByRole("dialog", { name: "Edit project" });
  await dlg.getByLabel("Description").fill("Updated description");
  await dlg.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByText("Updated description")).toBeVisible();

  await page.getByLabel("ZIP archive (.zip)").setInputFiles({ name: "sample.zip", mimeType: "application/zip", buffer: Buffer.from("PK-demo") });
  await page.getByRole("button", { name: "Upload ZIP" }).click();
  await expect(page.getByText("sample.zip").first()).toBeVisible();

  await page.getByLabel("Repository URL").fill("https://github.com/example/repo");
  await page.getByRole("button", { name: "Import repository" }).click();
  await expect(page.getByText("https://github.com/example/repo").first()).toBeVisible();

  await page.getByRole("button", { name: "Delete", exact: true }).first().click();
  await page.getByRole("button", { name: "Delete project" }).click();
  await page.getByRole("button", { name: "Confirm delete" }).click();
  await expect(page).toHaveURL(/\/app\/projects$/);
});

test("Phase 2 admin governance: role/status controls and audit filters", async ({ page }) => {
  await seed(page, "Administrator");
  await page.goto("/admin/users");
  await expect(page.getByLabel("Role for demo.dev@example.test")).toBeVisible();
  await page.getByLabel("Role for demo.dev@example.test").selectOption("Reviewer");
  await expect(page.getByLabel("Role for demo.dev@example.test")).toHaveValue("Reviewer");

  await page.goto("/admin/audit");
  await page.getByLabel("Filter action").fill("scan");
  await expect(page.getByText("Started scan").first()).toBeVisible();
  await page.getByLabel("Result").selectOption("Denied");
  await expect(page.getByText("Nothing here yet")).toBeVisible();
});
