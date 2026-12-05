import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { RemediationPage } from "@/features/remediation/RemediationPage";

let demoFlag = false;

vi.mock("@/lib/demo/mode", () => ({
  isDemoMode: () => demoFlag,
  modeText: (d: string, b: string) => (demoFlag ? d : b),
}));

vi.mock("@/app/providers", () => ({
  useAuth: () => ({
    user: { id: "u1", name: "Analyst", email: "analyst@example.test", role: "Security Analyst", demo: false },
    mode: "backend",
    can: () => true,
  }),
  useProject: () => ({
    projectId: "proj-p7",
    setProjectId: vi.fn(),
    projects: [
      {
        id: "proj-p7",
        name: "compose-edge-stack",
        environment: "Production",
        repoType: "ZIP",
        technology: "Docker Compose",
        riskScore: 84,
        critical: 1,
        high: 1,
        medium: 1,
        low: 0,
        gate: "PASS",
        updatedAt: "2026-12-04",
        status: "Active",
      },
    ],
  }),
}));

const recPriv = {
  id: "rec-1",
  projectId: "proj-p7",
  scanId: "scan-1",
  sourceRevision: "compose.zip @v1",
  findingId: "f-1",
  ruleCode: "REM-COMPOSE-PRIVILEGED",
  findingCategory: "MISCONFIGURATION",
  actionType: "DISABLE_PRIVILEGED_MODE",
  applicabilityStatus: "APPLICABLE",
  title: "Disable privileged container mode (docker-compose.yml)",
  description: "Privileged flag removes namespace isolation",
  correctiveAction: "Set privileged: false in docker-compose.yml",
  fixAvailable: false,
  kevListed: false,
  baselineDcrsScore: 84,
  evidenceCoveragePercent: 85,
  simulationSupported: true,
  manualReviewRequired: false,
  effort: "LOW",
  priorityScore: 91.5,
  priorityRank: 1,
  priorityRationale: "Priority 91.5 anchored on projected DCRS delta 21.0",
  algorithmVersion: "rk-v1.0 / rp-v1.0",
  affectedFile: "docker-compose.yml",
  affectedLine: 12,
  diffAvailable: true,
  status: "PROPOSED",
  limitations: "Containers using raw kernel modules cannot run unprivileged.",
  verificationInstructions: "Rescan modified compose manifest",
  createdAt: "2026-12-04T10:00:00Z",
};

const recNoFix = {
  id: "rec-2",
  projectId: "proj-p7",
  scanId: "scan-1",
  sourceRevision: "compose.zip @v1",
  findingId: "f-2",
  ruleCode: "REM-VULN-NOFIX",
  findingCategory: "VULNERABILITY",
  actionType: "MITIGATE_WITHOUT_FIX",
  applicabilityStatus: "FIX_NOT_AVAILABLE",
  title: "FIX_NOT_AVAILABLE: Manual triage for CVE-2026-0001",
  description: "No upstream patch available yet",
  correctiveAction: "Monitor vendor feed without upgrading blindly",
  cveId: "CVE-2026-0001",
  componentName: "legacy-codec",
  installedVersion: "0.9.0",
  fixAvailable: false,
  kevListed: true,
  baselineDcrsScore: 76,
  evidenceCoveragePercent: 75,
  simulationSupported: false,
  manualReviewRequired: true,
  effort: "HIGH",
  priorityScore: 67.4,
  priorityRank: 2,
  priorityRationale: "Manual queue elevated due to CISA KEV",
  algorithmVersion: "rk-v1.0 / rp-v1.0",
  affectedFile: "pom.xml",
  diffAvailable: false,
  status: "PROPOSED",
  limitations: "Do not invent fixed version.",
  verificationInstructions: "Await upstream patch",
  createdAt: "2026-12-04T10:00:00Z",
};

const simResult = {
  id: "sim-1",
  projectId: "proj-p7",
  baselineScanId: "scan-1",
  name: "What-If (1 action)",
  simulationAlgorithmVersion: "sim-dcrs-v1.0",
  dcrsAlgorithmVersion: "dcrs-v1.0",
  staleBaseline: false,
  status: "COMPLETED_HYPOTHETICAL",
  baselineRiskIndex: 84,
  projectedRiskIndex: 63,
  deltaRisk: 21,
  relativeReductionPercent: 25,
  baselineLowerBound: 79,
  baselineUpperBound: 89,
  projectedLowerBound: 59,
  projectedUpperBound: 67,
  lowerReduction: 18,
  upperReduction: 24,
  baselineEvidenceCoverage: 85,
  projectedEvidenceCoverage: 85,
  baselinePathCount: 3,
  projectedPathCount: 1,
  graphScopeCompatible: true,
  changedRelationships: [{ summary: "Removed HAS_PRIVILEGE_CONTEXT link" }],
  conflictsDetected: ["Conflict notice sample: checked compatibility"],
  assumptions: ["Assumes privileged: false keeps workload functional"],
  limitations: ["Simulation is hypothetical only; original baseline untouched"],
  explanation: "Recalculated DCRS drops from 84 to 63",
  createdAt: "2026-12-04T10:05:00Z",
  actions: [],
  findingDeltas: [],
};

const planDto = {
  id: "plan-1",
  projectId: "proj-p7",
  baselineScanId: "scan-1",
  sourceSimulationId: "sim-1",
  title: "Hardening Sprint 1",
  status: "PLANNED",
  createdByEmail: "analyst@example.test",
  createdAt: "2026-12-04T10:06:00Z",
  updatedAt: "2026-12-04T10:06:00Z",
  items: [
    {
      id: "item-1",
      planId: "plan-1",
      recommendationId: "rec-1",
      title: recPriv.title,
      actionType: "DISABLE_PRIVILEGED_MODE",
      effort: "LOW",
      displayOrder: 1,
      status: "PLANNED",
      manualReviewRequired: false,
      affectedFile: "docker-compose.yml",
      createdAt: "2026-12-04T10:06:00Z",
      updatedAt: "2026-12-04T10:06:00Z",
    },
  ],
  verifications: [
    {
      id: "ver-1",
      planId: "plan-1",
      baselineScanId: "scan-1",
      verificationScanId: "scan-2",
      overallOutcome: "VERIFIED_RESOLVED_WITHIN_SCAN_SCOPE",
      scopeCompatible: true,
      missingFiles: [],
      verifiedResolvedCount: 1,
      stillPresentCount: 0,
      partiallyAddressedCount: 0,
      inconclusiveCount: 0,
      manualRequiredCount: 0,
      baselineRiskIndex: 84,
      verifiedRiskIndex: 62.5,
      verifiedDeltaRisk: 21.5,
      projectedDeltaRisk: 21,
      itemOutcomes: [
        {
          recommendationId: "rec-1",
          title: recPriv.title,
          findingId: "f-1",
          actionType: "DISABLE_PRIVILEGED_MODE",
          outcome: "VERIFIED_RESOLVED_WITHIN_SCAN_SCOPE",
          reason: "Finding no longer detected in subsequent scan within original scope",
        },
      ],
      summary: "Verified against subsequent scan scan-2",
      triggeredByEmail: "analyst@example.test",
      verifiedAt: "2026-12-04T10:15:00Z",
    },
  ],
};

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    remediation: {
      list: vi.fn(),
      recommendations: vi.fn(),
      generate: vi.fn(),
      detail: vi.fn(),
      simulations: vi.fn(),
      simulate: vi.fn(),
      optimize: vi.fn(),
      plans: vi.fn(),
      createPlan: vi.fn(),
      updatePlanItem: vi.fn(),
      verifyPlan: vi.fn(),
      history: vi.fn(),
      analytics: vi.fn(),
    },
  },
}));

vi.mock("@/services/adapters", () => ({
  api: apiMock,
}));

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <RemediationPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Phase 7 Remediation & What-If Simulator frontend", () => {
  beforeEach(() => {
    demoFlag = false;
    vi.clearAllMocks();
    apiMock.remediation.recommendations.mockResolvedValue([recPriv, recNoFix]);
    apiMock.remediation.generate.mockResolvedValue([recPriv, recNoFix]);
    apiMock.remediation.detail.mockResolvedValue({
      recommendation: recPriv,
      diffPreview: "--- docker-compose.yml\n- privileged: true\n+ privileged: false",
      prerequisites: ["Test container capabilities"],
      compatibilityNotes: "Compatible",
      operationalImpact: "No restart downtime when rolling",
      sideEffects: "Kernel capability loss",
      references: ["CIS Docker Benchmark"],
      evidence: [
        { id: "ev-1", evidenceKind: "STATIC_MANIFEST_FINDING", certainty: "CONFIRMED", summary: "privileged: true at line 12", createdAt: "2026-12-04T10:00:00Z" },
      ],
      dependencies: [],
    });
    apiMock.remediation.simulations.mockResolvedValue([simResult]);
    apiMock.remediation.simulate.mockResolvedValue(simResult);
    apiMock.remediation.optimize.mockResolvedValue({
      projectId: "proj-p7",
      baselineScanId: "scan-1",
      algorithmName: "bounded-greedy-marginal-v1.0",
      maxCandidatesConsidered: 60,
      maxSimulationsAllowed: 120,
      simulationsExecuted: 2,
      durationMs: 12,
      truncated: false,
      conflictFiltered: false,
      baselineRiskIndex: 84,
      projectedRiskIndex: 63,
      totalDeltaRisk: 21,
      relativeReductionPercent: 25,
      totalEffortPoints: 1,
      skippedConflictsOrManual: [],
      selectedSteps: [
        { stepOrder: 1, recommendationId: "rec-1", title: recPriv.title, actionType: "DISABLE_PRIVILEGED_MODE", effort: "LOW", cumulativeProjectedRiskIndex: 63, marginalDeltaRisk: 21 },
      ],
      combinedSimulation: simResult,
      limitationsNote: "Greedy heuristic does not claim global optimum.",
    });
    apiMock.remediation.plans.mockResolvedValue([planDto]);
    apiMock.remediation.createPlan.mockResolvedValue(planDto);
    apiMock.remediation.updatePlanItem.mockResolvedValue(planDto);
    apiMock.remediation.verifyPlan.mockResolvedValue(planDto.verifications[0]);
    apiMock.remediation.history.mockResolvedValue([
      { id: "h-1", fromStatus: "PROPOSED", toStatus: "PLANNED", changedByEmail: "analyst@example.test", note: "Added to sprint", changedAt: "2026-12-04T10:06:00Z" },
    ]);
    apiMock.remediation.analytics.mockResolvedValue({
      totalRecommendations: 2,
      totalActionableRecommendations: 1,
      knownFixCount: 1,
      manualReviewCount: 1,
      openPlanCount: 1,
      plannedActionsCount: 1,
      verifiedCorrectiveActionsCount: 1,
      simulationCount: 1,
      latestProjectedRiskReduction: 21,
      latestVerifiedRiskReduction: 21.5,
      remainingContextualRisk: 62.5,
    });
  });

  it("preserves DemoRemediationPage untouched in demo mode", async () => {
    demoFlag = true;
    apiMock.remediation.list.mockResolvedValue([
      { id: "demo-1", title: "Demo Fix Item", priority: "P1", effort: "Low", deltaRisk: 14, selected: true },
    ]);
    renderPage();
    await waitFor(() => expect(screen.getByText(/Demo mode — no files are changed/)).toBeInTheDocument());
  });

  it("renders recommendations, filters unpatched vs applicable items, and opens evidence/diff drawer", async () => {
    renderPage();
    await waitFor(() => expect(screen.getByText(recPriv.title)).toBeInTheDocument());
    expect(screen.getAllByText(/FIX_NOT_AVAILABLE/).length).toBeGreaterThan(0);

    // Filter manual review only
    fireEvent.click(screen.getByLabelText("Manual review only"));
    expect(screen.queryByText(recPriv.title)).not.toBeInTheDocument();
    expect(screen.getByText(recNoFix.title)).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText("Manual review only"));

    // Inspect evidence & diff drawer
    fireEvent.click(screen.getAllByRole("button", { name: /Inspect Evidence & Diff/ })[0]);
    await waitFor(() => expect(screen.getByText("Read-Only Configuration Diff Preview")).toBeInTheDocument());
    expect(screen.getAllByText(/privileged: false/).length).toBeGreaterThan(0);
  });

  it("runs What-If simulation, displays hypothetical banner & conflict notice, auto-optimizes, and inspects plans/verification", async () => {
    renderPage();
    await waitFor(() => expect(screen.getByText(recPriv.title)).toBeInTheDocument());

    // Select item & simulate
    fireEvent.click(screen.getAllByLabelText("Select for What-If")[0]);
    fireEvent.click(screen.getByRole("button", { name: /Simulate Selected/ }));
    await waitFor(() => expect(screen.getByRole("note")).toHaveTextContent("Hypothetical What-If Simulation"));
    expect(screen.getByText("Detected Action Conflicts / Duplicates")).toBeInTheDocument();
    expect(screen.getByText("3 → 1")).toBeInTheDocument();

    // Auto-optimize
    fireEvent.click(screen.getByRole("button", { name: /Auto-Optimize Bundle/ }));
    await waitFor(() => expect(screen.getByText(/Bounded Greedy Optimizer Summary/)).toBeInTheDocument());

    // Switch to Remediation Plans & verify rescan outcome separated from simulated projection
    fireEvent.click(screen.getByRole("tab", { name: "Remediation Plans" }));
    await waitFor(() => expect(screen.getByText("Hardening Sprint 1")).toBeInTheDocument());
    expect(screen.getByText(/Verified ΔRisk: 21.5 \(Simulated Projected ΔRisk: 21\)/)).toBeInTheDocument();
    const select = screen.getByLabelText(`Status for ${recPriv.title}`) as HTMLSelectElement;
    expect(Array.from(select.options).map((o) => o.value)).not.toContain("VERIFIED");

    // History tab
    fireEvent.click(screen.getByRole("tab", { name: "History" }));
    await waitFor(() => expect(screen.getByText(/Added to sprint/)).toBeInTheDocument());
  });
});
