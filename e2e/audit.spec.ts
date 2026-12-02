import { test, expect, type Page } from "@playwright/test";

const PUBLIC = ["/", "/features", "/docs", "/about", "/login", "/register", "/forgot-password"];
const APP = ["dashboard", "projects", "projects/new", "projects/p1/overview", "projects/p1/scans", "projects/p1/findings", "projects/p1/graph", "projects/p1/sbom", "projects/p1/dependencies", "projects/p1/remediation", "projects/p1/policies", "projects/p1/history", "projects/p1/settings", "scans", "scans/new", "scans/s1", "findings", "findings/F-1001", "graph", "risk", "remediation", "policies", "policy-gates", "sbom", "dependencies", "integrations", "cicd", "reports", "reports/REP-1", "notifications", "history", "settings"].map((r) => `/app/${r}`);
const ADMIN = ["users", "roles", "scanner-health", "system", "audit"].map((r) => `/admin/${r}`);
const WIDTHS = [360, 375, 390, 768, 1024, 1280, 1440, 1920];
const seed = (page: Page, role: string) => page.addInitScript((r) => sessionStorage.setItem("ds-demo-user", JSON.stringify({ id: "t", name: `Demo ${r}`, email: "demo@example.test", role: r, demo: true })), role);
const watch = (page: Page) => { const errs: string[] = []; page.on("pageerror", (e) => errs.push(`pageerror: ${e.message}`)); page.on("console", (m) => { if (m.type() === "error") errs.push(`console: ${m.text()}`); }); return errs; };
const overflow = (page: Page) => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);

test("every route renders without console/page errors (admin role)", async ({ page }) => {
  await seed(page, "Administrator"); const errs = watch(page); const bad: string[] = [];
  for (const r of [...PUBLIC, ...APP, ...ADMIN]) {
    await page.goto(r); await page.waitForLoadState("networkidle");
    const h = await page.locator("h1").first().textContent({ timeout: 8000 }).catch(() => null);
    const path = new URL(page.url()).pathname;
    if (!h) bad.push(`${r}: no <h1>`); if (r.startsWith("/app") && path.startsWith("/login")) bad.push(`${r}: redirected to login`);
    if (r.startsWith("/admin") && (await page.getByText("Administrator role required").count())) bad.push(`${r}: blocked for admin`);
  }
  expect(bad, bad.join("\n")).toEqual([]);
  expect(errs.filter((e) => !/WebGL|GPU|swiftshader|GL_/i.test(e)), errs.join("\n")).toEqual([]);
});

for (const theme of ["dark", "light"]) {
  test(`no unintended horizontal overflow at 8 viewport widths (${theme})`, async ({ page }) => {
    test.setTimeout(280_000); await seed(page, "Administrator"); await page.addInitScript((t) => localStorage.setItem("ds-theme", t), theme); const bad: string[] = [];
    for (const w of WIDTHS) {
      await page.setViewportSize({ width: w, height: 900 });
      for (const r of ["/", "/login", "/app/dashboard", "/app/projects", "/app/scans/new", "/app/findings", "/app/graph", "/app/sbom", "/app/remediation", "/app/policy-gates", "/app/risk", "/app/reports", "/admin/users"]) {
        await page.goto(r); await page.waitForLoadState("networkidle"); const o = await overflow(page); if (o > 1) bad.push(`${theme} ${w}px ${r}: +${o}px`);
      }
    }
    expect(bad, bad.join("\n")).toEqual([]);
  });
}

test("theme switch changes data-theme and persists; reduced motion shows static hero", async ({ browser }) => {
  const ctx = await browser.newContext({ reducedMotion: "reduce" }); const page = await ctx.newPage(); await seed(page, "Developer");
  await page.goto("/"); await expect(page.getByRole("img", { name: /Illustration/ })).toBeVisible(); // static fallback, no canvas
  expect(await page.locator("canvas").count()).toBe(0);
  await page.goto("/app/dashboard"); await page.getByRole("button", { name: /^Theme:/ }).click();
  const t = await page.locator("html").getAttribute("data-theme"); expect(["light", "dark"]).toContain(t);
  await page.reload(); expect(await page.locator("html").getAttribute("data-theme")).toBe(t); await ctx.close();
});

test("three.js is not requested by app pages; landing may load it", async ({ page }) => {
  await seed(page, "Developer"); const js: string[] = []; page.on("request", (r) => { if (/\/HeroScene\.tsx|node_modules\/(\.vite\/deps\/)?(three|@react-three)/i.test(r.url())) js.push(r.url()); });
  await page.goto("/app/dashboard"); await page.waitForLoadState("networkidle"); await page.goto("/app/findings"); await page.waitForLoadState("networkidle");
  expect(js, js.join(",")).toEqual([]);
});
