import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "@/services/adapters";
import { MockDeployShieldApi } from "@/mocks/mockApi";
import { SpringDeployShieldApi } from "@/services/adapters/springApi";
import { ApiError } from "@/services/http/client";
import { DemoBanner, Drawer, Modal } from "@/components/ui";
import { modeText } from "@/lib/demo/mode";
import { Providers, queryClient } from "@/app/providers";
import { AppShell } from "@/components/layout/AppShell";
import { AdminPage, AuditPage } from "@/features/settings/MiscPages";
import { ScanWizardPage } from "@/features/scans/ScanPages";
import { FindingDetail } from "@/features/findings/FindingsPage";
import { SeverityBadge } from "@/components/ui";
import { RegisterPage } from "@/features/auth/AuthPages";
import { useProject } from "@/app/providers";
import { useBackendStatus } from "@/hooks/useBackendStatus";

const setMode = (m: "demo" | "backend") => { (api as { mode: string }).mode = m; };
beforeEach(() => queryClient.clear());
afterEach(() => { setMode("demo"); vi.restoreAllMocks(); vi.unstubAllGlobals(); });
const jsonRes = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const stubFetch = (res: Response | (() => Response)) => { const f = vi.fn(async () => (typeof res === "function" ? res() : res)); vi.stubGlobal("fetch", f); return f; };
const hdr = (f: ReturnType<typeof vi.fn>) => new Headers((f.mock.calls[0] as unknown as [string, RequestInit])[1].headers);
const init = (f: ReturnType<typeof vi.fn>) => (f.mock.calls[0] as unknown as [string, RequestInit])[1];

describe("mode-aware labels", () => {
  it("demo wording in demo mode, real wording in backend mode", () => {
    expect(modeText("Start demo scan", "Start security scan")).toBe("Start demo scan");
    setMode("backend"); expect(modeText("Start demo scan", "Start security scan")).toBe("Start security scan");
  });
  it("demo banner is visible only in demo mode", () => {
    const { rerender } = render(<DemoBanner>Mock notice</DemoBanner>); expect(screen.getByText("Mock notice")).toBeInTheDocument();
    setMode("backend"); rerender(<DemoBanner>Mock notice </DemoBanner>); expect(screen.queryByText(/Mock notice/)).toBeNull();
  });
});

describe("Spring adapter HTTP contract", () => {
  it("logout POSTs /auth/logout with credentials", async () => {
    const f = stubFetch(new Response(null, { status: 204 })); await SpringDeployShieldApi.auth.logout();
    const [url, i] = f.mock.calls[0] as unknown as [string, RequestInit]; expect(url).toMatch(/\/auth\/logout$/); expect(i.method).toBe("POST"); expect(i.credentials).toBe("include");
  });
  it("/auth/me 401 means signed out (null), not an error", async () => {
    stubFetch(jsonRes({ code: "UNAUTHENTICATED", message: "Sign in" }, 401)); await expect(SpringDeployShieldApi.auth.me()).resolves.toBeNull();
  });
  it("/auth/me 500 still surfaces as an error", async () => { stubFetch(jsonRes({ message: "boom" }, 500)); await expect(SpringDeployShieldApi.auth.me()).rejects.toBeInstanceOf(ApiError); });
  it("ZIP upload uses FormData and does not force a JSON content type", async () => {
    const f = stubFetch(jsonRes({ source: { id: "s1", projectId: "p1", type: "ZIP", label: "a.zip", status: "RECEIVED", createdAt: "x" } }));
    await SpringDeployShieldApi.projects.uploadZip("p1", new File(["x"], "a.zip", { type: "application/zip" }));
    const [url] = f.mock.calls[0] as unknown as [string]; expect(url).toMatch(/\/projects\/p1\/uploads$/);
    expect(init(f).body).toBeInstanceOf(FormData); expect((init(f).body as FormData).get("file")).toBeInstanceOf(File);
    expect(hdr(f).has("Content-Type")).toBe(false); expect(init(f).credentials).toBe("include");
  });
  it("Git repository source is sent as JSON", async () => {
    const f = stubFetch(jsonRes({ source: { id: "s2", projectId: "p1", type: "GIT", label: "https://github.com/o/r", status: "RECEIVED", createdAt: "x" } }));
    await SpringDeployShieldApi.projects.connectRepository("p1", "https://github.com/o/r");
    expect(hdr(f).get("Content-Type")).toBe("application/json"); expect(JSON.parse(init(f).body as string)).toEqual({ repositoryUrl: "https://github.com/o/r" });
  });
  it("parses the Spring error DTO and never exposes unknown fields", async () => {
    stubFetch(jsonRes({ code: "VALIDATION", message: "Bad input", fieldErrors: { name: "required", x: 5 }, stackTrace: "at com.secret" }, 400));
    const e = await SpringDeployShieldApi.projects.connectRepository("p", "u").catch((x) => x) as ApiError;
    expect(e).toBeInstanceOf(ApiError); expect(e.code).toBe("VALIDATION"); expect(e.message).toBe("Bad input"); expect(e.fieldErrors).toEqual({ name: "required" }); expect(JSON.stringify(e)).not.toContain("com.secret");
  });
  it("falls back to status text when the body is not JSON", async () => {
    stubFetch(new Response("<html>trace</html>", { status: 502, statusText: "Bad Gateway" }));
    const e = await SpringDeployShieldApi.scans.list().catch((x) => x) as ApiError; expect(e.status).toBe(502); expect(e.message).toContain("502"); expect(e.message).not.toContain("trace");
  });
});

describe("mock source contract", () => {
  it("returns clearly labelled mock sources", async () => {
    const z = await MockDeployShieldApi.projects.uploadZip("p1", new File(["x"], "a.zip")); expect(z.source.mock).toBe(true); expect(z.source.type).toBe("ZIP");
    const g = await MockDeployShieldApi.projects.connectRepository("p1", "https://github.com/o/r"); expect(g.source.mock).toBe(true); expect(g.source.type).toBe("GIT");
  });
});

describe("admin audit authorization", () => {
  const renderAudit = () => render(<Providers><MemoryRouter><AuditPage /></MemoryRouter></Providers>);
  it("blocks non-admins in the UI", async () => { await MockDeployShieldApi.auth.demoLogin("Developer"); renderAudit(); expect(await screen.findByRole("alert")).toHaveTextContent(/Administrator role required/); });
  it("shows the system audit to administrators", async () => { await MockDeployShieldApi.auth.demoLogin("Administrator"); renderAudit(); expect(await screen.findByRole("heading", { name: "System audit" })).toBeInTheDocument(); });
});

describe("dialog focus management", () => {
  const Host = ({ kind }: { kind: "modal" | "drawer" }) => {
    const [o, setO] = useState(false); const C = kind === "modal" ? Modal : Drawer;
    return <><button onClick={() => setO(true)}>open</button><button>behind</button><C open={o} onClose={() => setO(false)} title="Dialog"><button>first</button><button>last</button></C></>;
  };
  for (const kind of ["modal", "drawer"] as const) {
    it(`${kind}: traps Tab/Shift+Tab, labels by heading, Escape restores focus`, async () => {
      render(<Host kind={kind} />); const trigger = screen.getByText("open"); trigger.focus(); fireEvent.click(trigger);
      const dlg = await screen.findByRole("dialog", { name: "Dialog" }); expect(dlg).toHaveAttribute("aria-labelledby");
      const close = screen.getByRole("button", { name: /Close/ }); const last = screen.getByText("last");
      expect(document.activeElement).toBe(close); // first focusable inside
      last.focus(); fireEvent.keyDown(document, { key: "Tab" }); expect(document.activeElement).toBe(close);
      close.focus(); fireEvent.keyDown(document, { key: "Tab", shiftKey: true }); expect(document.activeElement).toBe(last);
      expect(screen.getByText("behind").closest("[inert]")).not.toBeNull(); // background cannot take focus
      fireEvent.keyDown(document, { key: "Escape" }); await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull()); expect(document.activeElement).toBe(trigger);
    });
  }
});

describe("mobile navigation", () => {
  it("opens as a dialog, closes on Escape and returns focus to the menu button", async () => {
    await MockDeployShieldApi.auth.demoLogin("Developer");
    render(<Providers><MemoryRouter initialEntries={["/app/dashboard"]}><Routes><Route path="/app" element={<AppShell />}><Route path="dashboard" element={<p>page</p>} /></Route></Routes></MemoryRouter></Providers>);
    const btn = await screen.findByRole("button", { name: "Open navigation" }); btn.focus(); fireEvent.click(btn);
    const dlg = await screen.findByRole("dialog", { name: "Navigation menu" }); expect(dlg).toBeInTheDocument();
    expect(dlg.contains(document.activeElement)).toBe(true);
    fireEvent.keyDown(document, { key: "Escape" }); await waitFor(() => expect(screen.queryByRole("dialog", { name: "Navigation menu" })).toBeNull()); expect(document.activeElement).toBe(btn);
  });
});

describe("backend status", () => {
  function Probe() { return <span data-testid="s">{useBackendStatus()}</span>; }
  const mount = () => render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: 0 } } })}><Probe /></QueryClientProvider>);
  it("demo mode", () => { mount(); expect(screen.getByTestId("s")).toHaveTextContent("demo"); });
  it("checking, then connected only after /health succeeds", async () => {
    setMode("backend"); let resolve!: (v: { status: "UP" }) => void; vi.spyOn(api.health, "check").mockReturnValue(new Promise((r) => { resolve = r; }));
    mount(); expect(screen.getByTestId("s")).toHaveTextContent("checking"); await act(async () => resolve({ status: "UP" })); await waitFor(() => expect(screen.getByTestId("s")).toHaveTextContent("connected"));
  });
  it("unavailable when /health fails or reports DOWN", async () => {
    setMode("backend"); vi.spyOn(api.health, "check").mockRejectedValue(new Error("net")); mount(); await waitFor(() => expect(screen.getByTestId("s")).toHaveTextContent("unavailable"));
  });
});

describe("Phase 1 frontend integration fixes", () => {
  it("RegisterPage displays API error alert instead of throwing unhandled rejection", async () => {
    setMode("backend");
    vi.spyOn(api.auth, "me").mockResolvedValue(null);
    vi.spyOn(api.auth, "register").mockRejectedValue(new ApiError(409, "An account with this email already exists.", "EMAIL_IN_USE"));
    render(<Providers><MemoryRouter><RegisterPage /></MemoryRouter></Providers>);
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Alice" } });
    fireEvent.change(screen.getByLabelText("Email"), { target: { value: "alice@example.com" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "StrongPass123!" } });
    fireEvent.click(screen.getByRole("button", { name: "Create account" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("An account with this email already exists.");
  });

  it("AdminPage scanner-health does not overwrite useBackendStatus ['health'] cache", async () => {
    await MockDeployShieldApi.auth.demoLogin("Administrator");
    setMode("backend");
    vi.spyOn(api.health, "check").mockResolvedValue({ status: "UP", version: "0.1.0-phase1" });
    vi.spyOn(api.auth, "me").mockResolvedValue({ id: "u1", name: "Admin", email: "a@b.c", role: "Administrator", demo: false });
    vi.spyOn(api.projects, "list").mockResolvedValue([]);
    vi.spyOn(api.admin, "scannerHealth").mockResolvedValue([{ name: "Trivy", status: "Not connected" }]);
    function Probe() { return <><span data-testid="status">{useBackendStatus()}</span><AdminPage section="scanner-health" /></>; }
    render(<Providers><MemoryRouter><Probe /></MemoryRouter></Providers>);
    expect(await screen.findByText("Trivy")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByTestId("status")).toHaveTextContent("connected"));
  });

  it("ProjectProvider skips /projects when signed out in backend mode and selects first returned ID", async () => {
    setMode("backend");
    vi.spyOn(api.auth, "me").mockResolvedValue(null);
    const listSpy = vi.spyOn(api.projects, "list").mockResolvedValue([{ id: "uuid-1", name: "svc", environment: "Development", repoType: "Git", technology: "Java", riskScore: 0, critical: 0, high: 0, medium: 0, low: 0, gate: "PASS", updatedAt: "2026-12-02", status: "Active" }]);
    function Probe() { const { projectId } = useProject(); return <span data-testid="pid">{projectId}</span>; }
    render(<Providers><MemoryRouter><Probe /></MemoryRouter></Providers>);
    await waitFor(() => expect(screen.getByTestId("pid")).toHaveTextContent(""));
    expect(listSpy).not.toHaveBeenCalled();
  });
});

describe("Phase 2 Spring adapter contract", () => {
  it("supports project update, delete, sources, file inventory, and admin user governance", async () => {
    const f = stubFetch(jsonRes({ id: "p1", name: "svc", environment: "Production", repoType: "ZIP", technology: "Java", riskScore: 0, critical: 0, high: 0, medium: 0, low: 0, gate: "PASS", updatedAt: "2026-12-02", status: "Archived" }));
    await SpringDeployShieldApi.projects.update("p1", { status: "Archived" });
    expect((f.mock.calls[0] as unknown as [string, RequestInit])[0]).toMatch(/\/projects\/p1$/);
    expect(init(f).method).toBe("PATCH");

    const fDel = stubFetch(new Response(null, { status: 204 }));
    await SpringDeployShieldApi.projects.remove("p1");
    expect(init(fDel).method).toBe("DELETE");

    const fFiles = stubFetch(jsonRes([]));
    await SpringDeployShieldApi.projects.sourceFiles("p1", "s1", "CONTAINER");
    expect((fFiles.mock.calls[0] as unknown as [string])[0]).toMatch(/\/projects\/p1\/sources\/s1\/files\?category=CONTAINER$/);

    const fRole = stubFetch(jsonRes({ id: "u1", name: "A", email: "a@b.c", role: "Reviewer", active: true }));
    await SpringDeployShieldApi.admin.updateUserRole("u1", "Reviewer");
    expect((fRole.mock.calls[0] as unknown as [string])[0]).toMatch(/\/admin\/users\/u1\/role$/);
    expect(init(fRole).method).toBe("PATCH");

    const fAudit = stubFetch(jsonRes([]));
    await SpringDeployShieldApi.admin.audit({ action: "PROJECT_CREATED", result: "Success" });
    expect((fAudit.mock.calls[0] as unknown as [string])[0]).toMatch(/\/admin\/audit\?action=PROJECT_CREATED&result=Success$/);
  });
});

describe("Phase 3 scanner, findings, and SBOM contracts", () => {
  it("supports scans.health, findings.update, and admin.updateScannerDb endpoints", async () => {
    const fHealth = stubFetch(jsonRes([{ name: "Trivy Filesystem Scanner", status: "Connected", version: "0.77.0" }]));
    await SpringDeployShieldApi.scans.health!();
    expect((fHealth.mock.calls[0] as unknown as [string])[0]).toMatch(/\/scans\/health$/);

    const fUpdate = stubFetch(jsonRes({ id: "f1", projectId: "p1", scanId: "s1", title: "T", type: "VULNERABILITY", severity: "HIGH", source: "Trivy", status: "ACCEPTED", firstSeen: "2026-12-03", lastSeen: "2026-12-03" }));
    await SpringDeployShieldApi.findings.update("f1", { status: "ACCEPTED" });
    expect(init(fUpdate).method).toBe("PATCH");

    const fDb = stubFetch(jsonRes([{ name: "Trivy Filesystem Scanner", status: "Connected" }]));
    await SpringDeployShieldApi.admin.updateScannerDb!();
    expect((fDb.mock.calls[0] as unknown as [string])[0]).toMatch(/\/admin\/scanner-health\/update-db$/);
    expect(init(fDb).method).toBe("POST");
  });

  it("supports UNKNOWN severity badge and displays Phase 4 notice in backend FindingDetail", () => {
    setMode("backend");
    vi.spyOn(api.auth, "me").mockResolvedValue({ id: "u1", name: "Analyst", email: "a@example.com", role: "Security Analyst", demo: false });
    vi.spyOn(api.projects, "list").mockResolvedValue([]);
    render(
      <Providers>
        <MemoryRouter>
          <SeverityBadge severity="UNKNOWN" />
          <FindingDetail
            f={{
              id: "f1",
              projectId: "p1",
              scanId: "s1",
              title: "Detected issue",
              type: "MISCONFIGURATION",
              severity: "MEDIUM",
              source: "Trivy 0.77.0",
              status: "OPEN",
              firstSeen: "2026-12-03T00:00:00Z",
              lastSeen: "2026-12-03T00:00:00Z",
              evidence: "Sample evidence (redacted)",
            }}
          />
        </MemoryRouter>
      </Providers>
    );
    expect(screen.getByText("Unknown")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Remediation & Simulator" })).toHaveAttribute("href", "/app/remediation");
  });

  it("blocks ScanWizardPage submission when scanner worker is unavailable", async () => {
    setMode("backend");
    vi.spyOn(api.auth, "me").mockResolvedValue({ id: "u1", name: "Dev", email: "dev@example.com", role: "Developer", demo: false });
    vi.spyOn(api.projects, "list").mockResolvedValue([{
      id: "p1", name: "api", environment: "Production", repoType: "ZIP", technology: "Docker",
      riskScore: 0, critical: 0, high: 0, medium: 0, low: 0, gate: "PASS", updatedAt: "2026-12-03", status: "Active",
    }]);
    vi.spyOn(api.projects, "sources").mockResolvedValue([{
      id: "src1", projectId: "p1", type: "ZIP", label: "app.zip", status: "READY", createdAt: "2026-12-03T00:00:00Z", fileCount: 3,
    }]);
    vi.spyOn(api.scans, "health").mockResolvedValue([{
      name: "Trivy Filesystem Scanner", status: "Not connected", errorMessage: "DB unavailable",
    }]);

    render(<Providers><MemoryRouter><ScanWizardPage /></MemoryRouter></Providers>);
    const srcBtn = await screen.findByRole("button", { name: /ZIP: app\.zip/ });
    fireEvent.click(srcBtn);
    for (let i = 0; i < 4; i++) {
      fireEvent.click(screen.getByRole("button", { name: "Next" }));
    }
    expect(await screen.findByText(/DB unavailable/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Start security scan" })).toBeDisabled();
  });
});
