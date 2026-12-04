import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { Finding } from "@/types";
import { RiskPage } from "@/features/risk/RiskPage";
import { FindingDetail } from "@/features/findings/FindingsPage";
import { RiskProfilesAdminSection } from "@/features/risk/RiskProfilesAdminSection";

let demoFlag = false;

vi.mock("@/lib/demo/mode", () => ({
  isDemoMode: () => demoFlag,
  modeText: (d: string, b: string) => (demoFlag ? d : b),
}));

vi.mock("@/app/providers", () => ({
  useAuth: () => ({
    user: { id: "u1", name: "Admin", email: "admin@example.test", role: "Administrator", demo: false },
    mode: "backend",
    can: () => true,
  }),
  useProject: () => ({
    projectId: "proj-1",
    setProjectId: vi.fn(),
    projects: [
      {
        id: "proj-1",
        name: "checkout-api",
        environment: "Production",
        repoType: "ZIP",
        technology: "Node.js",
        riskScore: 84,
        critical: 1,
        high: 1,
        medium: 0,
        low: 0,
        gate: "PASS",
        updatedAt: "2026-12-04",
        status: "Active",
      },
    ],
  }),
}));

const mockSummary = vi.fn();
const mockPrioritized = vi.fn();
const mockAssetCtx = vi.fn();
const mockRuns = vi.fn();
const mockReassess = vi.fn();
const mockUpdateAssetCtx = vi.fn();
const mockFindingRisk = vi.fn();
const mockProfiles = vi.fn();
const mockCreateProfile = vi.fn();

vi.mock("@/services/adapters", () => ({
  api: {
    mode: "backend",
    findings: {
      risk: (...args: unknown[]) => mockFindingRisk(...args),
      update: vi.fn(),
      intelligence: vi.fn(),
      history: vi.fn().mockResolvedValue([]),
    },
    risk: {
      get: vi.fn().mockResolvedValue([]),
      summary: (...args: unknown[]) => mockSummary(...args),
      prioritized: (...args: unknown[]) => mockPrioritized(...args),
      assetContext: (...args: unknown[]) => mockAssetCtx(...args),
      assetContextHistory: vi.fn().mockResolvedValue([]),
      assessmentRuns: (...args: unknown[]) => mockRuns(...args),
      reassess: (...args: unknown[]) => mockReassess(...args),
      updateAssetContext: (...args: unknown[]) => mockUpdateAssetCtx(...args),
      profiles: () => mockProfiles(),
    },
    admin: {
      createRiskProfile: (...args: unknown[]) => mockCreateProfile(...args),
      activateRiskProfile: vi.fn(),
    },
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

describe("Phase 5 Context-Aware Risk UI Components", () => {
  beforeEach(() => {
    demoFlag = false;
    vi.clearAllMocks();
    mockSummary.mockResolvedValue({
      runId: "run-1",
      projectId: "proj-1",
      scanId: "scan-1",
      profileKey: "default-research-v1",
      profileVersionLabel: "1.0.0",
      algorithmVersion: "dcrs-v1.0",
      projectRiskIndex: 82.4,
      highestFindingScore: 89.2,
      criticalCount: 1,
      highCount: 1,
      mediumCount: 0,
      lowCount: 0,
      minimalCount: 0,
      insufficientContextCount: 0,
      acceptedExcludedCount: 0,
      falsePositiveExcludedCount: 0,
      duplicateGroupCount: 0,
      averageEvidenceCoverage: 91.5,
      kevListedCount: 1,
      assessedAt: "2026-12-04T10:00:00Z",
      topPrioritizedFindings: [],
    });
    mockPrioritized.mockResolvedValue([
      {
        findingId: "f-kev",
        projectId: "proj-1",
        scanId: "scan-1",
        title: "Lodash Prototype Pollution",
        cve: "CVE-2020-8203",
        findingCategory: "VULNERABILITY",
        originalSeverity: "MEDIUM",
        findingStatus: "OPEN",
        contextualRiskScore: 89.2,
        lowerBoundScore: 85.0,
        upperBoundScore: 92.5,
        riskClassification: "CRITICAL",
        uncertaintyBandSpan: "CRITICAL",
        evidenceCoveragePercent: 95.0,
        insufficientContext: false,
        kevListed: true,
        epssProbability: 0.78,
        missingFactors: [],
        explanation: "Promoted to CRITICAL due to CISA KEV and public Ingress.",
        assessedAt: "2026-12-04T10:00:00Z",
      },
    ]);
    mockAssetCtx.mockResolvedValue({
      projectId: "proj-1",
      environmentTier: "UNKNOWN",
      businessCriticality: "UNKNOWN",
      dataSensitivity: "UNKNOWN",
      serviceImportance: "UNKNOWN",
      configured: false,
    });
    mockRuns.mockResolvedValue([
      {
        id: "run-1",
        projectId: "proj-1",
        scanId: "scan-1",
        profileKey: "default-research-v1",
        profileVersionLabel: "1.0.0",
        algorithmVersion: "dcrs-v1.0",
        triggerType: "INITIAL_SCAN",
        status: "COMPLETED",
        findingsEvaluated: 2,
        insufficientContextCount: 0,
        durationMs: 14,
        createdAt: "2026-12-04T10:00:00Z",
        projectRiskIndex: 82.4,
      },
    ]);
    mockFindingRisk.mockResolvedValue({
      id: "fra-1",
      runId: "run-1",
      findingId: "f-kev",
      findingTitle: "Lodash Prototype Pollution",
      cve: "CVE-2020-8203",
      originalSeverity: "MEDIUM",
      findingCategory: "VULNERABILITY",
      algorithmVersion: "dcrs-v1.0",
      profileVersionLabel: "1.0.0",
      evidenceTimestamp: "2026-12-04T10:00:00Z",
      assessedAt: "2026-12-04T10:00:00Z",
      contextualRiskScore: 89.2,
      lowerBoundScore: 85.0,
      upperBoundScore: 92.5,
      riskClassification: "CRITICAL",
      uncertaintyBandSpan: "CRITICAL",
      evidenceCoveragePercent: 95.0,
      insufficientContext: false,
      kevListed: true,
      epssProbability: 0.78,
      missingFactors: [],
      staleFactors: [],
      conflictingFactors: [],
      inapplicableFactors: [],
      factors: [
        {
          factorKey: "KEV_EVIDENCE",
          factorLabel: "Known Exploitation Evidence (KEV)",
          state: "KNOWN",
          normalizedValue: 1.0,
          weight: 0.15,
          weightedContribution: 0.15,
          evidenceSource: "CISA KEV",
          evidenceReference: "CVE-2020-8203",
          reason: "Confirmed active exploitation in CISA KEV catalog",
        },
      ],
      correlations: [
        {
          correlationMethod: "DIRECT_FILE_PATH",
          confidence: "HIGH",
          serviceName: "public-gateway",
          rationale: "Matched k8s/ingress-service.yaml",
        },
      ],
      explanation: "Promoted to CRITICAL due to CISA KEV active exploitation and public Ingress.",
    });
  });

  it("renders backend RiskPage with DCRS summary, prioritized rows, uncertainty bounds, and breakdown drawer", async () => {
    renderWithClient(<RiskPage />);
    const indexNodes = await screen.findAllByText("82.4");
    expect(indexNodes.length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/Lodash Prototype Pollution/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/Bounds \[85, 92\.5\]/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/Unconfigured \(UNKNOWN\)/)).toBeInTheDocument();

    fireEvent.click(screen.getAllByRole("button", { name: "Inspect Breakdown" })[0]);
    expect(await screen.findByText(/Confirmed active exploitation in CISA KEV catalog/)).toBeInTheDocument();
    expect(screen.getByText(/DIRECT_FILE_PATH/)).toBeInTheDocument();
  });

  it("renders real FindingDetail Context tab factor breakdown instead of Phase 5 placeholder in backend mode", async () => {
    const finding: Finding = {
      id: "f-kev",
      projectId: "proj-1",
      scanId: "scan-1",
      title: "Lodash Prototype Pollution",
      type: "VULNERABILITY",
      severity: "MEDIUM",
      source: "Trivy",
      resource: "lodash",
      cve: "CVE-2020-8203",
      contextScore: 89,
      status: "OPEN",
      firstSeen: "2026-12-04T09:00:00Z",
      lastSeen: "2026-12-04T10:00:00Z",
    };

    renderWithClient(<FindingDetail f={finding} />);
    fireEvent.click(screen.getByRole("tab", { name: "Context" }));
    await waitFor(() => expect(mockFindingRisk).toHaveBeenCalledWith("f-kev"));
    expect(await screen.findByText(/Promoted to CRITICAL due to CISA KEV/)).toBeInTheDocument();
  });

  it("validates risk profile weight sums in RiskProfilesAdminSection", async () => {
    mockProfiles.mockResolvedValue([
      {
        id: "prof-sys",
        profileKey: "default-research-v1",
        name: "Default DCRS Research Baseline (v1.0)",
        systemBaseline: true,
        activeVersionLabel: "1.0.0",
        versions: [
          {
            id: "v1",
            versionNumber: 1,
            versionLabel: "1.0.0",
            algorithmVersion: "dcrs-v1.0",
            weights: { VULNERABILITY_SEVERITY: 0.25 },
            thresholds: { CRITICAL: 80, HIGH: 60, MEDIUM: 40, LOW: 20 },
            minEvidenceCoverage: 30,
            active: true,
            immutableBaseline: true,
            createdAt: "2026-12-04T00:00:00Z",
          },
        ],
      },
    ]);

    renderWithClient(<RiskProfilesAdminSection />);
    expect(await screen.findByText("Immutable Baseline")).toBeInTheDocument();
    const saveBtn = screen.getByRole("button", { name: "Save Custom Profile Version" });
    expect(saveBtn).toBeEnabled();

    const sevInput = screen.getByLabelText("VULNERABILITY_SEVERITY");
    fireEvent.change(sevInput, { target: { value: "0.90" } });
    expect(saveBtn).toBeDisabled();
  });
});
