import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { PoliciesPage, PolicyGatePage } from "@/features/policies/PolicyPages";

let demoFlag = false;
let userRole = "Security Analyst";

vi.mock("@/lib/demo/mode", () => ({
  isDemoMode: () => demoFlag,
  modeText: (d: string, b: string) => (demoFlag ? d : b),
}));

vi.mock("@/app/providers", () => ({
  useAuth: () => ({
    user: { id: "u1", name: "Analyst", email: "analyst@example.test", role: userRole, demo: false },
    mode: "backend",
    can: (perm: string) => {
      if (userRole === "Developer") return perm !== "policy:manage" && perm !== "remediation:approve";
      return true;
    },
  }),
  useProject: () => ({
    projectId: "proj-p8",
    setProjectId: vi.fn(),
    projects: [
      {
        id: "proj-p8",
        name: "policy-gate-app",
        environment: "Production",
        repoType: "ZIP",
        technology: "Docker",
        riskScore: 76,
        critical: 1,
        high: 0,
        medium: 0,
        low: 0,
        gate: "FAIL",
        updatedAt: "2026-12-05",
        status: "Active",
      },
    ],
  }),
}));

const { apiMock } = vi.hoisted(() => {
  const samplePolicies = [
  {
    id: "pol-1",
    organizationId: "org-1",
    policyKey: "prod-baseline",
    name: "Production Baseline",
    description: "Mandatory prod gate",
    scope: "ORGANIZATION",
    environmentScope: "PRODUCTION",
    enforcementMode: "ENFORCE",
    status: "ACTIVE",
    mandatory: true,
    activeVersionId: "ver-1",
    activeVersionNumber: 1,
    ownerEmail: "analyst@example.test",
    createdAt: "2026-12-05T10:00:00Z",
    updatedAt: "2026-12-05T10:00:00Z",
    versions: [
      {
        id: "ver-1",
        policyId: "pol-1",
        versionNumber: 1,
        versionLabel: "v1.0",
        status: "ACTIVE",
        changeDescription: "Initial baseline",
        immutableChecksum: "abcdef1234567890abcdef1234567890",
        createdByEmail: "analyst@example.test",
        activatedByEmail: "analyst@example.test",
        activatedAt: "2026-12-05T10:00:00Z",
        createdAt: "2026-12-05T10:00:00Z",
        rules: [
          {
            id: "r-1",
            ruleCode: "PROD-CRIT-01",
            ruleType: "MAX_CRITICAL_VULNERABILITIES",
            name: "Maximum Critical Vulnerabilities",
            category: "VULNERABILITY",
            operator: "LTE",
            thresholdValue: "0",
            requiredEvidence: ["COMPLETED_SCAN", "TRIVY_VULNERABILITIES"],
            evaluationScope: "PROJECT",
            severity: "CRITICAL",
            enforcementMode: "ENFORCE",
            missingEvidenceBehavior: "BLOCK",
            exceptionEligible: true,
            explanationTemplate: "{observed}",
            standardsRefs: ["NIST SP 800-218 RV.1"],
          },
        ],
      },
    ],
  },
];

const blockedDecision = {
  decisionId: "dec-1",
  gateEvaluationId: "ge-1",
  evaluationRunId: "run-1",
  candidateId: "cand-1",
  projectId: "proj-p8",
  sourceLabel: "kev.zip",
  sourceChecksum: "deadbeef12345678",
  artifactType: "SOURCE_REVISION",
  environment: "PRODUCTION",
  scanId: "scan-1",
  decision: "BLOCK",
  eligible: false,
  validityStatus: "VALID",
  engineVersion: "gate-v1.0",
  evidenceStatus: "CURRENT",
  blockingViolationCount: 1,
  reviewRequirementCount: 0,
  advisoryCount: 0,
  unknownEvidenceCount: 0,
  policyVersionReferences: ["ver-1"],
  appliedExceptionIds: [],
  recommendedActions: ["#1 [REM-VULN-KEV] Upgrade log4j-core to 2.17.1+"],
  explanation: "BLOCK: Detected 1 unresolved mandatory blocking violation(s).",
  evaluatedAt: "2026-12-05T11:00:00Z",
  validUntil: "2026-12-06T11:00:00Z",
  evaluatedRules: [
    {
      id: "er-1",
      policyId: "pol-1",
      policyVersionId: "ver-1",
      ruleCode: "PROD-CRIT-01",
      ruleType: "MAX_CRITICAL_VULNERABILITIES",
      ruleName: "Maximum Critical Vulnerabilities",
      category: "VULNERABILITY",
      enforcementMode: "ENFORCE",
      outcome: "VIOLATED",
      operator: "LTE",
      observedValue: "1",
      requiredValue: "LTE 0",
      exceptionEligible: true,
      exceptionApplied: false,
      explanation: "Found 1 critical vulnerabilities (limit: 0).",
      standardsRefs: ["NIST SP 800-218 RV.1"],
      evidence: [{ evidenceKind: "CRITICAL_VULNERABILITY", findingId: "f-1", sourceFile: "pom.xml", lineStart: 12, certainty: "CONFIRMED", summary: "CVE-2021-44228" }],
    },
  ],
};

const apiMock = {
  policies: {
    list: vi.fn().mockResolvedValue([]),
    save: vi.fn(),
    evaluate: vi.fn().mockResolvedValue({ result: "FAIL", environment: "Production", latestScan: "Demo", explanation: "Demo fail", rules: [] }),
    ruleRegistry: vi.fn().mockResolvedValue([
      {
        ruleType: "BLOCK_CONFIRMED_SECRETS",
        defaultRuleCode: "POL-SEC",
        title: "Prohibit Confirmed Secrets",
        category: "SECRET",
        valueType: "BOOLEAN",
        allowedOperators: ["EQ", "NEQ"],
        requiredEvidence: ["COMPLETED_SCAN", "SECRET_SCAN"],
        defaultSeverity: "CRITICAL",
        defaultMissingEvidenceBehavior: "BLOCK",
        defaultExceptionEligible: false,
        evaluationScope: "FINDING",
        complianceNote: "Non-exceptionable secret control",
        standardsRefs: ["NIST SP 800-218 PW.1"],
      },
    ]),
    templates: vi.fn().mockResolvedValue([
      {
        templateKey: "prod-baseline",
        name: "Production Security Baseline",
        description: "Strict prod gate",
        scope: "ORGANIZATION",
        environmentScope: "PRODUCTION",
        enforcementMode: "ENFORCE",
        mandatory: true,
        disclaimer: "Review thresholds before activation.",
        rules: [{ ruleCode: "PROD-SEC", ruleType: "BLOCK_CONFIRMED_SECRETS", operator: "EQ", thresholdValue: false }],
      },
    ]),
    listSecurityPolicies: vi.fn().mockResolvedValue(samplePolicies),
    effectivePolicies: vi.fn().mockResolvedValue({
      projectId: "proj-p8",
      environment: "PRODUCTION",
      activePolicyCount: 1,
      totalEffectiveRules: 1,
      resolvedPolicies: samplePolicies,
      effectiveRules: samplePolicies[0].versions[0].rules,
      conflictsDetected: [
        { ruleType: "MAX_CRITICAL_VULNERABILITIES", resolution: "RETAINED_STRICTER_ORG_THRESHOLD", message: "Mandatory org threshold enforced." },
      ],
      precedenceNotes: ["Precedence order: ORGANIZATION (mandatory) -> ENVIRONMENT -> PROJECT."],
    }),
    orgAnalytics: vi.fn().mockResolvedValue({
      scope: "ORG", activePolicies: 1, activePolicyVersions: 1, totalEvaluations: 3,
      passCount: 1, blockCount: 1, reviewRequiredCount: 1, incompleteEvidenceCount: 0,
      activeExceptions: 0, expiredExceptions: 0, pendingApprovals: 0, staleDecisions: 0,
      violationsByCategory: { VULNERABILITY: 2 }, topViolatedRules: [{ ruleCode: "PROD-CRIT-01", violations: 2 }],
      decisionsByEnvironment: {},
    }),
    simulate: vi.fn().mockResolvedValue({
      id: "sim-1", projectId: "proj-p8", scanId: "scan-1", environment: "PRODUCTION",
      simulatedDecision: "BLOCK", baselineDecision: "BLOCK", authoritative: false,
      violatedCount: 1, unknownCount: 0, satisfiedCount: 1,
      limitations: "Isolated dry-run simulation only; never authorizes deployment.",
      ruleComparisons: [{ ruleCode: "PROD-CRIT-01", outcome: "VIOLATED", explanation: "1 > 0" }],
      simulatedByEmail: "analyst@example.test", simulatedAt: "2026-12-05T11:00:00Z",
    }),
    decisions: vi.fn().mockResolvedValue([blockedDecision]),
    evaluateProjectGate: vi.fn().mockResolvedValue({
      ...blockedDecision,
      decisionId: "dec-2",
      decision: "PASS",
      eligible: true,
      blockingViolationCount: 0,
      explanation: "PASS: All mandatory rules satisfied.",
    }),
    exceptions: vi.fn().mockResolvedValue([
      {
        id: "exc-1", projectId: "proj-p8", ruleCode: "PROD-CRIT-01", scopeLabel: "Temporary mitigation",
        justification: "Compensating egress rule verified", status: "REQUESTED",
        requestedByEmail: "dev@example.test", expiresAt: "2026-12-12T12:00:00Z",
        createdAt: "2026-12-05T10:00:00Z", updatedAt: "2026-12-05T10:00:00Z", currentlyExpired: false,
      },
    ]),
    reviews: vi.fn().mockResolvedValue([
      {
        id: "rev-1", projectId: "proj-p8", candidateId: "cand-1", reason: "Verify EPSS unavailable context",
        status: "PENDING", requestedByEmail: "analyst@example.test",
        expiresAt: "2026-12-07T12:00:00Z", createdAt: "2026-12-05T10:00:00Z",
      },
    ]),
      requestException: vi.fn().mockResolvedValue({ id: "exc-2", ruleCode: "PROD-CRIT-01", status: "REQUESTED" }),
      approveException: vi.fn().mockResolvedValue({ id: "exc-1", ruleCode: "PROD-CRIT-01", status: "APPROVED" }),
    },
  };
  return { apiMock };
});

vi.mock("@/services/adapters", () => ({
  api: apiMock,
}));

function wrap(ui: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>
  );
}

describe("Phase 8 Security Policy Engine & Automated Gate UI", () => {
  beforeEach(() => {
    demoFlag = false;
    userRole = "Security Analyst";
    vi.clearAllMocks();
  });

  it("preserves demo mode behavior on PoliciesPage and PolicyGatePage", async () => {
    demoFlag = true;
    wrap(<PoliciesPage />);
    expect(await screen.findByText(/Demo policies — stored in frontend state only/)).toBeInTheDocument();

    wrap(<PolicyGatePage />);
    expect(await screen.findByText(/Demo evaluation of mock findings/)).toBeInTheDocument();
  });

  it("renders policy catalog, templates, precedence conflicts, and isolated dry-run simulation in backend mode", async () => {
    wrap(<PoliciesPage />);
    expect(await screen.findByText("Security Policy Engine")).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "Production Baseline" })).toBeInTheDocument();
    expect(screen.getByText(/Immutable/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Templates" }));
    expect(await screen.findByText("Review thresholds before activation.")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Effective & Precedence" }));
    expect(await screen.findByText(/Precedence Conflicts Resolved/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Dry-Run Simulator" }));
    fireEvent.click(screen.getByRole("button", { name: /Run Dry-Run Simulation/ }));
    expect(await screen.findByText(/Non-Authoritative Dry Run/)).toBeInTheDocument();
  });

  it("renders BLOCK gate decision with Phase 7 links, exception request/approval, and self-approval block", async () => {
    wrap(<PolicyGatePage />);
    expect(await screen.findByText(/BLOCK — Deployment Prevented/)).toBeInTheDocument();
    expect(screen.getByText(/Upgrade log4j-core to 2.17.1\+/)).toBeInTheDocument();

    // Exception queue checks
    fireEvent.click(screen.getByRole("tab", { name: "Exceptions Queue" }));
    const approveBtn = await screen.findByRole("button", { name: "Approve" });
    expect(approveBtn).not.toBeDisabled(); // dev@ requested, analyst@ logged in -> allowed

    // Manual review self-approval guard: analyst@ requested rev-1 -> button disabled!
    fireEvent.click(screen.getByRole("tab", { name: "Manual Review Queue" }));
    const selfApproveBtn = await screen.findByRole("button", { name: "Approve Review" });
    expect(selfApproveBtn).toBeDisabled();

    // Evaluate updated gate -> PASS
    fireEvent.click(screen.getByRole("button", { name: /Evaluate Deployment Gate/ }));
    await waitFor(() => expect(apiMock.policies.evaluateProjectGate).toHaveBeenCalled());
    expect(await screen.findByText(/PASS — Eligible for Deployment/)).toBeInTheDocument();
  });

  it("hides policy modification controls cleanly for Developer read-only policy access", async () => {
    userRole = "Developer";
    wrap(<PoliciesPage />);
    await screen.findByText("Security Policy Engine");
    fireEvent.click(screen.getByRole("tab", { name: "Rule Builder" }));
    expect(await screen.findByText(/Read-only view: Security Analyst or Administrator role required/)).toBeInTheDocument();
  });
});
