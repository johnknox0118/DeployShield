import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { CicdPage, NotificationsPage } from "@/features/settings/MiscPages";

let demoFlag = false;
let userRole = "Security Analyst";

if (typeof globalThis.ResizeObserver === "undefined") {
  globalThis.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
}

vi.mock("@/lib/demo/mode", () => ({
  isDemoMode: () => demoFlag,
  modeText: (d: string, b: string) => (demoFlag ? d : b),
}));

vi.mock("@/app/providers", () => ({
  useAuth: () => ({
    user: { id: "u1", name: "Analyst", email: "analyst@example.test", role: userRole, demo: false },
    mode: demoFlag ? "demo" : "backend",
    can: (perm: string) => {
      if (userRole === "Developer") return perm !== "policy:manage" && perm !== "admin:view";
      return true;
    },
  }),
  useProject: () => ({
    projectId: "proj-p9",
    setProjectId: vi.fn(),
    projects: [{ id: "proj-p9", name: "pay-service", environment: "Production" }],
  }),
  useTheme: () => ({ theme: "dark", setTheme: vi.fn() }),
}));

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    projects: {
      list: vi.fn(async () => [{ id: "proj-p9", name: "pay-service", environment: "Production" }]),
    },
    notifications: {
      list: vi.fn(async () => [
        {
          id: "notif-1",
          type: "Blocked CI pipeline",
          severity: "CRITICAL",
          projectId: "proj-p9",
          message: "CI integration BLOCKED commit abc123",
          read: false,
          at: "2026-12-07T10:00:00Z",
        },
      ]),
      markRead: vi.fn(async () => {}),
      markAllRead: vi.fn(async () => ({ markedRead: 1 })),
    },
    cicd: {
      analytics: vi.fn(async () => ({
        totalIntegrations: 1,
        activeIntegrations: 1,
        verifiedIntegrations: 1,
        totalExecutions: 2,
        runningExecutions: 0,
        authorizedContinuations: 1,
        blockedExecutions: 1,
        reviewRequiredExecutions: 0,
        failedExecutions: 0,
        cancelledExecutions: 0,
        averageDurationMs: 4200,
        outcomesByDecision: { PASS: 1, BLOCK: 1 },
        executionsByEnvironment: { PRODUCTION: 2 },
        executionsByProvider: { GITHUB_ACTIONS: 2 },
      })),
      listIntegrations: vi.fn(async () => [
        {
          id: "int-1",
          organizationId: "org-1",
          projectId: "proj-p9",
          projectName: "pay-service",
          integrationName: "gh-main-gate",
          providerType: "GITHUB_ACTIONS",
          canonicalRepoIdentity: "acme/pay-service",
          repositoryUrl: "https://github.com/acme/pay-service",
          allowedGitRefs: ["refs/heads/main"],
          allowedEnvironments: ["PRODUCTION"],
          status: "ACTIVE",
          connectivityStatus: "VERIFIED",
          createdByEmail: "analyst@example.test",
          createdAt: "2026-12-07T09:00:00Z",
          updatedAt: "2026-12-07T09:30:00Z",
          credentials: [],
        },
      ]),
      listWebhookDeliveries: vi.fn(async () => []),
      createCredential: vi.fn(async () => ({
        credential: {
          id: "cred-1",
          integrationId: "int-1",
          publicCredentialId: "dsc_abc123",
          label: "GitHub Actions Token",
          allowedScopes: ["pipeline:trigger", "pipeline:read", "gate:read"],
          status: "ACTIVE",
          expiresAt: "2027-03-07T09:00:00Z",
          createdByEmail: "analyst@example.test",
          createdAt: "2026-12-07T09:00:00Z",
        },
        plaintextToken: "dsp_m_dsc_abc123_EphemeralSecretValue",
        securityWarning: "Copy now — shown once.",
      })),
      listExecutions: vi.fn(async () => [
        {
          id: "exec-1",
          organizationId: "org-1",
          projectId: "proj-p9",
          projectName: "pay-service",
          integrationId: "int-1",
          integrationName: "gh-main-gate",
          providerType: "GITHUB_ACTIONS",
          triggerType: "MACHINE_API",
          providerRunAttempt: 1,
          repositoryIdentity: "acme/pay-service",
          gitRef: "refs/heads/main",
          commitSha: "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
          sourceVerificationStatus: "VERIFIED_COMMIT",
          environment: "PRODUCTION",
          status: "COMPLETED",
          gateDecision: "BLOCK",
          continuationAllowed: false,
          authorizationScope: "SOURCE_STAGE_ONLY",
          scanId: "scan-1",
          triggeredBy: "credential:dsc_abc123",
          createdAt: "2026-12-07T10:00:00Z",
          durationMs: 4200,
          events: [],
        },
      ]),
      getExecution: vi.fn(async () => ({
        id: "exec-1",
        organizationId: "org-1",
        projectId: "proj-p9",
        projectName: "pay-service",
        integrationId: "int-1",
        integrationName: "gh-main-gate",
        providerType: "GITHUB_ACTIONS",
        triggerType: "MACHINE_API",
        providerRunAttempt: 1,
        repositoryIdentity: "acme/pay-service",
        gitRef: "refs/heads/main",
        commitSha: "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
        sourceChecksum: "deadbeef",
        sourceVerificationStatus: "VERIFIED_COMMIT",
        environment: "PRODUCTION",
        status: "COMPLETED",
        gateDecision: "BLOCK",
        continuationAllowed: false,
        authorizationScope: "SOURCE_STAGE_ONLY",
        scanId: "scan-1",
        triggeredBy: "credential:dsc_abc123",
        createdAt: "2026-12-07T10:00:00Z",
        durationMs: 4200,
        events: [
          {
            id: "ev-1",
            eventSequence: 1,
            eventType: "GATE_EVALUATION_COMPLETED",
            newStatus: "COMPLETED",
            details: "Decision=BLOCK",
            occurredAt: "2026-12-07T10:00:04Z",
          },
        ],
      })),
    },
  },
}));

vi.mock("@/services/adapters", () => ({ api: apiMock }));

function wrap(ui: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return (
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>
  );
}

describe("Phase 9 CI/CD & Notifications UI", () => {
  beforeEach(() => {
    demoFlag = false;
    userRole = "Security Analyst";
    vi.clearAllMocks();
  });

  it("renders live BackendCicdView in backend mode and keeps SOURCE_STAGE_ONLY scope visible", async () => {
    render(wrap(<CicdPage />));
    expect(await screen.findByRole("heading", { name: "CI/CD Automation & Source Gate" })).toBeInTheDocument();
    expect(screen.getByText("authorizationScope=SOURCE_STAGE_ONLY")).toBeInTheDocument();
    expect(await screen.findByText("Gate Decision Outcomes")).toBeInTheDocument();
  });

  it("generates one-time token and clears plaintext secret immediately when dismissed", async () => {
    render(wrap(<CicdPage />));
    fireEvent.click(screen.getByRole("tab", { name: "Integrations" }));
    const manageBtn = await screen.findByRole("button", { name: "Manage Tokens & Webhook" });
    fireEvent.click(manageBtn);

    fireEvent.click(screen.getByRole("button", { name: "Generate Scoped Token" }));
    const tokenEl = await screen.findByTestId("one-time-machine-token");
    expect(tokenEl.textContent).toContain("dsp_m_dsc_abc123_EphemeralSecretValue");

    fireEvent.click(screen.getByRole("button", { name: /Dismiss & Clear/i }));
    await waitFor(() => expect(screen.queryByTestId("one-time-machine-token")).toBeNull());
  });

  it("hides CI management controls from read-only Developer role", async () => {
    userRole = "Developer";
    render(wrap(<CicdPage />));
    await screen.findByRole("heading", { name: "CI/CD Automation & Source Gate" });
    expect(screen.queryByRole("button", { name: "New CI Integration" })).toBeNull();
  });

  it("displays execution timeline drawer with cross-module links", async () => {
    render(wrap(<CicdPage />));
    fireEvent.click(screen.getByRole("tab", { name: "Pipeline Runs" }));
    const timelineBtn = await screen.findByRole("button", { name: "Timeline" });
    fireEvent.click(timelineBtn);

    expect(await screen.findByText(/Execution Timeline/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Inspect Scan" })).toHaveAttribute("href", "/app/scans/scan-1");
    expect(screen.getByRole("link", { name: "Policy Gates" })).toHaveAttribute("href", "/app/policy-gates");
  });

  it("preserves demo mode CI/CD template notice when isDemoMode is true", () => {
    demoFlag = true;
    render(wrap(<CicdPage />));
    expect(screen.getByText(/No integrations are connected\. Steps and snippets are templates only\./)).toBeInTheDocument();
  });

  it("renders live NotificationsPage without demo banner in backend mode and supports Mark all read", async () => {
    render(wrap(<NotificationsPage />));
    expect(await screen.findByText("Blocked CI pipeline")).toBeInTheDocument();
    expect(screen.queryByText(/MOCK DATA/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Mark all read" }));
    await waitFor(() => expect(apiMock.notifications.markAllRead).toHaveBeenCalledTimes(1));
  });
});
