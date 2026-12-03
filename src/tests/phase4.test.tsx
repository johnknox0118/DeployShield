import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { Finding } from "@/types";
import { FindingDetail } from "@/features/findings/FindingsPage";
import { HistoryPage } from "@/features/reports/HistoryPage";

vi.mock("@/lib/demo/mode", () => ({
  isDemoMode: () => false,
  modeText: (_d: string, b: string) => b,
}));

vi.mock("@/app/providers", () => ({
  useAuth: () => ({
    user: { id: "u1", name: "Analyst", email: "analyst@example.test", role: "Security Analyst", demo: false },
    mode: "backend",
    can: () => true,
  }),
  useProject: () => ({
    projectId: "p1",
    setProjectId: vi.fn(),
    projects: [{ id: "p1", name: "maven-proj", environment: "Production", repoType: "ZIP", technology: "Java", riskScore: 0, critical: 1, high: 0, medium: 0, low: 0, gate: "PASS", updatedAt: "2026-12-03", status: "Active" }],
  }),
}));

const mockIntelligence = vi.fn();
const mockHistory = vi.fn();
const mockReview = vi.fn();
const mockCompare = vi.fn();
const mockScansList = vi.fn();

vi.mock("@/services/adapters", () => ({
  api: {
    mode: "backend",
    findings: {
      intelligence: (...args: unknown[]) => mockIntelligence(...args),
      history: (...args: unknown[]) => mockHistory(...args),
      review: (...args: unknown[]) => mockReview(...args),
      update: vi.fn(),
    },
    scans: {
      list: () => mockScansList(),
      compare: (...args: unknown[]) => mockCompare(...args),
    },
    risk: { history: vi.fn().mockResolvedValue([]) },
  },
}));

function renderWithClient(ui: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>
  );
}

describe("Phase 4 frontend intelligence & governance components", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("renders Intelligence tab with EPSS/KEV unknown vs available states and validates review justification", async () => {
    mockIntelligence.mockResolvedValue({
      findingId: "f-1",
      cveId: "CVE-2021-44228",
      scannerSeverity: "CRITICAL",
      externalSeverity: "CRITICAL",
      cvssVersion: "3.1",
      cvssBaseScore: 10.0,
      cvssAuthority: "NVD",
      kevStatus: "LISTED",
      kevDetail: { vendor: "Apache", product: "Log4j", vulnerabilityName: "Log4Shell", knownRansomwareUse: "Known" },
      freshnessStatus: "FRESH",
      cweIds: ["CWE-502"],
      aliases: ["GHSA-jfh8-c2jp-5v3q"],
      fixedVersions: ["2.17.1"],
    });
    mockHistory.mockResolvedValue([]);

    const finding: Finding = {
      id: "f-1",
      projectId: "p1",
      scanId: "s-1",
      title: "Log4j RCE",
      type: "VULNERABILITY",
      severity: "CRITICAL",
      source: "TRIVY",
      cve: "CVE-2021-44228",
      status: "OPEN",
      firstSeen: "2026-12-03T00:00:00Z",
      lastSeen: "2026-12-03T00:00:00Z",
      kevListed: true,
    };

    renderWithClient(<FindingDetail f={finding} />);
    fireEvent.click(screen.getByRole("tab", { name: "Intelligence" }));

    await waitFor(() => {
      expect(screen.getByText(/LISTED/)).toBeInTheDocument();
      expect(screen.getByText(/EPSS score unknown \/ unavailable/i)).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText("Target status"), { target: { value: "ACCEPTED" } });
    fireEvent.change(screen.getByLabelText(/Justification/), { target: { value: "too" } });
    fireEvent.click(screen.getByRole("button", { name: "Submit review" }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(/at least 8 characters/i);
    });
    expect(mockReview).not.toHaveBeenCalled();
  });

  it("displays incomplete comparison warnings cleanly when target scan failed", async () => {
    mockScansList.mockResolvedValue([
      { id: "scan-2", projectId: "p1", projectName: "maven-proj", status: "FAILED", startedAt: "2026-12-03T10:00:00Z", findings: 0, scanners: ["TRIVY"], environment: "Production" },
      { id: "scan-1", projectId: "p1", projectName: "maven-proj", status: "COMPLETED", startedAt: "2026-12-02T10:00:00Z", findings: 3, scanners: ["TRIVY"], environment: "Production" },
    ]);
    mockCompare.mockResolvedValue({
      projectId: "p1",
      baselineScan: { scanId: "scan-1", status: "COMPLETED", startedAt: "2026-12-02T10:00:00Z", findingsCount: 3 },
      targetScan: { scanId: "scan-2", status: "FAILED", startedAt: "2026-12-03T10:00:00Z", findingsCount: 0 },
      comparisonIncomplete: true,
      limitations: ["Target scan did not complete (FAILED); absent findings are NOT classified as resolved."],
      newFindingsCount: 0,
      noLongerDetectedCount: 0,
      persistentFindingsCount: 0,
      changedFindingsCount: 0,
      addedComponentsCount: 0,
      removedComponentsCount: 0,
      updatedComponentsCount: 0,
      newlyDetected: [],
      noLongerDetected: [],
      persistent: [],
      changedFindings: [],
      addedComponents: [],
      removedComponents: [],
      updatedComponents: [],
    });

    renderWithClient(<HistoryPage />);
    await waitFor(() => {
      expect(screen.getByText(/Comparison marked incomplete/i)).toBeInTheDocument();
      expect(screen.getByText(/Target scan did not complete \(FAILED\)/i)).toBeInTheDocument();
    });
  });
});
