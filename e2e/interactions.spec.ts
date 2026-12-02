import { test, expect, type Page } from "@playwright/test";
const seed = (page: Page, role = "Security Analyst") => page.addInitScript((r) => sessionStorage.setItem("ds-demo-user", JSON.stringify({ id: "t", name: `Demo ${r}`, email: "demo@example.test", role: r, demo: true })), role);
const rows = (page: Page) => page.locator("table tbody tr");

test("login/register/forgot forms validate and demo entry works", async ({ page }) => {
  await page.goto("/login"); await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByText("Enter a valid email")).toBeVisible(); await expect(page.getByText("At least 8 characters")).toBeVisible();
  await page.locator("#password").fill("short"); await page.getByRole("button", { name: "Show password" }).click(); await expect(page.locator("#password")).toHaveAttribute("type", "text");
  await page.getByLabel("Email").fill("a@b.co"); await page.locator("#password").fill("longenough1"); await page.getByRole("button", { name: "Sign in" }).click(); await expect(page).toHaveURL(/\/app\/dashboard/);
  await page.goto("/register"); await page.getByRole("button", { name: "Create account" }).click(); await expect(page.getByText("Enter your name")).toBeVisible();
  await page.goto("/forgot-password"); await page.getByLabel("Email").fill("a@b.co"); await page.getByRole("button", { name: "Send reset link" }).click(); await expect(page.getByText(/no email is sent/)).toBeVisible();
});

test("findings: filters, search, empty state, sort, drawer tabs, status action", async ({ page }) => {
  await seed(page); await page.goto("/app/findings"); await expect(rows(page).first()).toBeVisible(); const all = await rows(page).count();
  await page.getByLabel("Severity").selectOption("CRITICAL"); const crit = await rows(page).count(); expect(crit).toBeGreaterThan(0); expect(crit).toBeLessThan(all);
  await page.getByLabel("Severity").selectOption("All"); await page.getByLabel("Type").selectOption("SECRET"); expect(await rows(page).count()).toBe(1);
  await page.getByLabel("Type").selectOption("All"); await page.getByLabel("Search findings").fill("zzzz-no-match"); await expect(page.getByText("No findings match these filters")).toBeVisible();
  await page.getByLabel("Search findings").fill("log-core"); expect(await rows(page).count()).toBe(1);
  await rows(page).first().click(); const dlg = page.getByRole("dialog");
  for (const t of ["Evidence", "Context", "Remediation", "Relationships", "History", "Overview"]) { await dlg.getByRole("tab", { name: t }).click(); await expect(dlg.getByRole("tabpanel")).toBeVisible(); }
  await dlg.getByRole("tab", { name: "Overview" }).focus(); await page.keyboard.press("ArrowRight"); await expect(dlg.getByRole("tab", { name: "Evidence" })).toHaveAttribute("aria-selected", "true");
  await dlg.getByRole("button", { name: "Add to Remediation Plan" }).click(); await expect(dlg.getByRole("button", { name: /Added to plan/ })).toBeDisabled();
  await dlg.getByRole("button", { name: "Mark Accepted" }).click(); await page.keyboard.press("Escape");
  await page.getByLabel("Search findings").fill("log-core"); await page.getByLabel("Status").selectOption("ACCEPTED"); expect(await rows(page).count()).toBe(1);
});

test("findings: sort header and pagination", async ({ page }) => {
  await seed(page); await page.goto("/app/findings"); await page.getByRole("button", { name: "ID", exact: true }).click(); await expect(page.locator("th[aria-sort]")).toHaveAttribute("aria-sort", "ascending");
  await page.getByRole("button", { name: "ID", exact: true }).click(); await expect(page.locator("th[aria-sort]")).toHaveAttribute("aria-sort", "descending");
  await expect(page.getByRole("button", { name: "Previous" })).toBeDisabled(); await page.getByRole("button", { name: "Next", exact: true }).click(); await expect(page.getByText(/Page 2 \/ 2/)).toBeVisible();
});

test("projects: filters, grid/table toggle, create project", async ({ page }) => {
  await seed(page); await page.goto("/app/projects"); await expect(page.getByRole("link", { name: "payments-api" })).toBeVisible();
  await page.getByLabel("Environment").selectOption("Production"); await expect(page.getByRole("link", { name: "web-storefront" })).toHaveCount(0);
  await page.getByLabel("Environment").selectOption("All"); await page.getByLabel("Gate").selectOption("PASS"); await expect(page.getByRole("link", { name: "ml-inference" })).toBeVisible();
  await page.getByLabel("Search projects").fill("nope"); await expect(page.getByText("No projects match these filters")).toBeVisible(); await page.getByLabel("Search projects").fill("");
  await page.getByRole("button", { name: /Switch to table view/ }).click(); await expect(page.getByRole("table", { name: "Projects" })).toBeVisible();
  await page.getByRole("link", { name: "New project" }).click(); await page.getByRole("button", { name: "Create demo project" }).click(); await expect(page.getByText("Name is required")).toBeVisible();
  await page.getByRole("radio", { name: /Git repository/ }).click(); await page.getByLabel("Project name").fill("git-proj"); await page.getByLabel("Technology").fill("Go"); await page.getByLabel("Repository URL").fill("ftp://x"); await page.getByRole("button", { name: "Create demo project" }).click(); await expect(page.getByRole("alert")).toBeVisible();
});

test("graph: modes, search, type/risk filters, zoom controls, node list drawer", async ({ page }) => {
  await seed(page); await page.goto("/app/graph"); await expect(page.locator("canvas").first()).toBeVisible();
  for (const m of ["Risk Path", "Dependency", "Exposure", "Topology"]) { await page.getByRole("button", { name: m, exact: true }).click(); await expect(page.getByRole("button", { name: m, exact: true })).toHaveAttribute("aria-pressed", "true"); }
  await page.getByLabel("Search nodes").fill("orders"); await page.getByRole("button", { name: "secret", exact: true }).click(); await page.getByRole("button", { name: "critical", exact: true }).click();
  for (const l of ["Zoom in", "Zoom out", "Fit to screen", "Reset graph", "Full screen"]) await page.getByRole("button", { name: l }).click();
  await page.getByRole("button", { name: "Exit full screen" }).click();
  await page.getByRole("button", { name: /^orders-db/ }).click(); await expect(page.getByRole("dialog")).toContainText("Why is this risky?"); await page.keyboard.press("Escape");
});

test("remediation, sbom, policies, gate, risk, history interactions", async ({ page }) => {
  await seed(page); await page.goto("/app/remediation");
  await page.getByLabel("Simulate").nth(0).check(); await page.getByLabel("Simulate").nth(1).check(); await expect(page.getByText("Risk reduction")).toBeVisible();
  for (const t of ["Planned fixes", "Completed fixes", "Prioritized fixes"]) { await page.getByRole("tab", { name: t }).click(); await expect(page.getByRole("tabpanel")).toBeVisible(); }
  await page.goto("/app/sbom"); await page.getByLabel("Search packages").fill("log"); expect(await rows(page).count()).toBe(1); await page.getByLabel("Dependency type").selectOption("transitive"); await expect(page.getByText("No results", { exact: false }).or(page.getByText("0 results"))).toBeVisible();
  await expect(page.getByRole("button", { name: /Export CycloneDX/ })).toBeDisabled();
  await page.goto("/app/policies"); for (const e of ["Development", "Testing", "Production"]) await page.getByRole("tab", { name: e }).click();
  await page.getByRole("button", { name: "Edit" }).first().click(); const d = page.getByRole("dialog"); await d.getByLabel("Rule name").fill("Renamed rule"); await d.getByRole("button", { name: "Save policy" }).click(); await expect(page.getByText("Renamed rule")).toBeVisible();
  await page.goto("/app/policy-gates"); await page.getByLabel("Environment").selectOption("Development"); await expect(page.getByText(/Rules evaluated/)).toBeVisible(); await page.getByLabel("Environment").selectOption("Production"); await expect(page.getByText("Blocked by:").first()).toBeVisible();
  await page.goto("/app/history"); await page.getByLabel("From", { exact: true }).selectOption("v1.0"); await page.getByLabel("To", { exact: true }).selectOption("v1.2"); await expect(page.getByText(/Risk score change/)).toBeVisible();
  await page.goto("/app/risk"); await expect(page.getByText("Risk delta").first()).toBeVisible();
});

test("notifications, reports, settings, cicd, theme, user menu", async ({ page }) => {
  await seed(page); await page.goto("/app/notifications"); await expect(page.getByRole("button", { name: "Mark read" }).first()).toBeVisible(); const unread = await page.getByRole("button", { name: "Mark read" }).count(); expect(unread).toBeGreaterThan(0);
  await page.getByRole("button", { name: "Mark read" }).first().click(); await expect(page.getByRole("button", { name: "Mark read" })).toHaveCount(unread - 1);
  await page.getByLabel("Status").selectOption("Unread"); await page.getByLabel("Severity").selectOption("LOW"); await expect(page.getByText("No notifications match")).toBeVisible();
  await page.goto("/app/reports"); await page.getByLabel("Report name").fill("My report"); await page.getByRole("button", { name: "Create report configuration" }).click(); await expect(page.getByRole("link", { name: "My report" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Generate" }).first()).toBeDisabled(); await page.getByRole("link", { name: "My report" }).click(); await expect(page.getByText(/Export is a placeholder/)).toBeVisible();
  await page.goto("/app/settings"); for (const t of ["Appearance", "Notifications", "Backend", "Security", "About", "General"]) { await page.getByRole("tab", { name: t }).click(); await expect(page.getByRole("tabpanel")).toBeVisible(); }
  await page.getByRole("tab", { name: "Backend" }).click(); await expect(page.getByText("Demo mode — no backend").first()).toBeVisible();
  await page.getByRole("tab", { name: "Appearance" }).click(); await page.getByRole("radio", { name: "light" }).click(); await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.goto("/app/cicd"); await expect(page.getByText("Not Connected").first()).toBeVisible(); await expect(page.getByText("Generate integration token")).toBeVisible();
  await page.getByLabel("User menu").click(); await page.getByRole("button", { name: "Sign out" }).click(); await expect(page).toHaveURL("http://localhost:5173/"); expect(await page.evaluate(() => sessionStorage.getItem("ds-demo-user"))).toBeNull(); // session cleared (init script re-seeds on later navigations)
});

test("sidebar navigation reaches every primary page; collapse works; role guards", async ({ page }) => {
  await seed(page, "Administrator"); await page.goto("/app/dashboard"); const nav = page.getByRole("navigation", { name: "Primary" });
  for (const n of ["Projects", "Scan & Analyze", "Findings", "Security Graph", "SBOM & Dependencies", "Remediation", "Policies & Gates", "CI/CD", "Reports", "Audit History", "Notifications", "Settings", "Users", "Roles", "Scanner Health", "System"]) { await nav.getByRole("link", { name: n, exact: true }).click(); await expect(page.locator("h1").first()).toBeVisible(); }
  await page.getByRole("button", { name: "Collapse sidebar" }).click(); await expect(page.getByRole("button", { name: "Expand sidebar" })).toBeVisible();
  await page.goto("/admin/scanner-health"); await expect(page.getByText("Not connected").first()).toBeVisible();
  const p2 = await page.context().newPage(); await p2.addInitScript(() => sessionStorage.setItem("ds-demo-user", JSON.stringify({ id: "r", name: "Demo Reviewer", email: "d@e.t", role: "Reviewer", demo: true })));
  await p2.goto("/app/scans/new"); await expect(p2.getByRole("alert")).toContainText("cannot start scans"); await p2.goto("/app/projects"); await expect(p2.getByRole("link", { name: "New project" })).toHaveCount(0);
});

test("scan progress: cancel works and event stream is labelled mock", async ({ page }) => {
  await seed(page); await page.goto("/app/scans/new"); await page.getByLabel("ZIP file").setInputFiles({ name: "a.zip", mimeType: "application/zip", buffer: Buffer.from("x") });
  await page.getByRole("button", { name: "Attach ZIP" }).click(); for (let i = 0; i < 4; i++) await page.getByRole("button", { name: "Next" }).click(); await page.getByRole("button", { name: "Start demo scan" }).click();
  await expect(page.getByText("Mock stream")).toBeVisible(); await expect(page.getByText(/Mock scan output/).first()).toBeVisible(); await page.getByRole("button", { name: "Cancel" }).click(); await expect(page.getByText(/cancelled/i).first()).toBeVisible({ timeout: 8000 });
});
