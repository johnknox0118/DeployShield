import type { DeployShieldApi } from "@/services/adapters/api";
import type * as T from "@/types";
import * as d from "./data";
import { DEMO_SCAN_STAGES } from "@/features/scans/scanStages";

const delay = <R,>(v: R, ms = 250): Promise<R> => new Promise((r) => setTimeout(() => r(structuredClone(v)), ms));
const state = {
  projects: [...d.projects], findings: [...d.findings], policies: [...d.policies], notifications: [...d.notifications],
  reports: [{ id: "REP-1", name: "Weekly summary (mock)", format: "PDF", createdAt: "2026-11-27", projectId: "p1" }] as T.ReportItem[],
  scans: [...d.scans], user: null as T.AuthUser | null,
  sources: [] as T.ProjectSource[],
  users: [...d.users],
};
// Demo session survives a page refresh. Stores ONLY the fictional demo user (no token/secret), in sessionStorage, mock adapter only.
const KEY = "ds-demo-user";
const loadUser = (): T.AuthUser | null => { try { const v = sessionStorage.getItem(KEY); return v ? (JSON.parse(v) as T.AuthUser) : null; } catch { return null; } };
const saveUser = (u: T.AuthUser | null) => { try { if (u) sessionStorage.setItem(KEY, JSON.stringify(u)); else sessionStorage.removeItem(KEY); } catch { /* storage unavailable */ } };
state.user = loadUser();
const live = new Map<string, { cancelled: boolean }>();
let seq = 100;

export const MockDeployShieldApi: DeployShieldApi = {
  mode: "demo",
  health: { check: async () => ({ status: "UP" as const }) },
  auth: {
    login: async (email) => { if (!email.includes("@")) throw new Error("Invalid credentials (mock)"); state.user = { id: "u1", name: "Demo User", email, role: "Developer", demo: true }; saveUser(state.user); return delay(state.user); },
    register: async (name, email) => { state.user = { id: "u9", name, email, role: "Developer", demo: true }; saveUser(state.user); return delay(state.user); },
    me: () => delay(state.user),
    demoLogin: async (role) => { state.user = { id: "demo", name: `Demo ${role}`, email: "demo@example.test", role, demo: true }; saveUser(state.user); return delay(state.user, 150); },
    logout: async () => { state.user = null; saveUser(null); },
  },
  projects: {
    list: () => delay(state.projects), get: (id) => delay(state.projects.find((p) => p.id === id)),
    create: async (p) => {
      const np: T.Project = { id: `p${++seq}`, ...p, riskScore: 0, critical: 0, high: 0, medium: 0, low: 0, gate: "PASS", updatedAt: new Date().toISOString().slice(0, 10), status: "Active", sourceCount: 0 };
      state.projects.unshift(np); return delay(np);
    },
    update: async (id, patch) => {
      const p = state.projects.find((x) => x.id === id);
      if (!p) throw new Error("Project not found (mock)");
      Object.assign(p, patch, { updatedAt: new Date().toISOString().slice(0, 10) });
      return delay(p, 150);
    },
    remove: async (id) => {
      state.projects = state.projects.filter((x) => x.id !== id);
      state.sources = state.sources.filter((s) => s.projectId !== id);
      return delay(undefined, 150);
    },
    sources: (projectId) => delay(state.sources.filter((s) => s.projectId === projectId), 150),
    source: async (projectId, sourceId) => {
      const s = state.sources.find((x) => x.projectId === projectId && x.id === sourceId);
      if (!s) throw new Error("Source not found (mock)");
      return delay(s, 100);
    },
    sourceFiles: async () => delay([], 100),
    deleteSource: async (projectId, sourceId) => {
      state.sources = state.sources.filter((s) => !(s.projectId === projectId && s.id === sourceId));
      return delay(undefined, 100);
    },
    // Mock sources: nothing is uploaded or read. Metadata only, clearly flagged `mock: true`.
    uploadZip: async (projectId, file) => {
      const src: T.ProjectSource = { id: `src-${++seq}`, projectId, type: "ZIP", label: file.name, sizeBytes: file.size, status: "READY", createdAt: new Date().toISOString(), mock: true };
      state.sources.unshift(src);
      return delay({ source: src, message: "Mock source: file contents were not read or uploaded." }, 200);
    },
    connectRepository: async (projectId, repositoryUrl) => {
      const src: T.ProjectSource = { id: `src-${++seq}`, projectId, type: "GIT", label: repositoryUrl, status: "READY", createdAt: new Date().toISOString(), mock: true };
      state.sources.unshift(src);
      return delay({ source: src, message: "Mock source: repository was not contacted." }, 200);
    },
  },
  scans: {
    list: () => delay(state.scans), get: (id) => delay(state.scans.find((s) => s.id === id)),
    start: async (req) => {
      const id = `s${++seq}`; live.set(id, { cancelled: false });
      const pr = state.projects.find((p) => p.id === req.projectId);
      state.scans.unshift({ id, projectId: req.projectId, projectName: pr?.name ?? "unknown", status: "RUNNING", startedAt: new Date().toISOString().slice(0, 16).replace("T", " "), findings: 0, scanners: req.scanners, environment: req.environment });
      return delay({ scanId: id }, 200);
    },
    cancel: async (id) => { const l = live.get(id); if (l) l.cancelled = true; },
    events: (id, onEvent) => {
      // Simulated SSE stream — always labelled "Mock stream".
      const ctl = live.get(id) ?? { cancelled: false }; let i = 0; let p = 0; let closed = false; let started = false;
      const emit = (e: Omit<T.ScanEvent, "scanId" | "timestamp">) => onEvent({ scanId: id, timestamp: new Date().toISOString(), ...e });
      const timer = setInterval(() => {
        if (closed) return;
        if (ctl.cancelled) { emit({ type: "SCAN_CANCELLED", message: "Mock scan cancelled" }); clearInterval(timer); return; }
        if (!started) { started = true; emit({ type: "SCAN_STARTED", message: "Mock scan output: started" }); }
        const stage = DEMO_SCAN_STAGES[i];
        if (p === 0) emit({ type: "STAGE_STARTED", stage, message: `Mock scan output: ${stage} started` });
        p += 50; emit({ type: "STAGE_PROGRESS", stage, progress: p, message: `Mock scan output: ${stage} ${p}%` });
        if (stage === "Vulnerability scan" && p === 50) emit({ type: "FINDING_DISCOVERED", findingId: "F-1001", message: "Mock finding: F-1001 (example)" });
        if (stage === "Secret scan" && p === 50) emit({ type: "FINDING_DISCOVERED", findingId: "F-1003", message: "Mock finding: F-1003 (example)" });
        if (p >= 100) {
          emit({ type: "STAGE_COMPLETED", stage, message: `Mock scan output: ${stage} completed` }); i++; p = 0;
          if (i >= DEMO_SCAN_STAGES.length) {
            emit({ type: "SCAN_COMPLETED", message: "Demo scan result ready (mock data)" }); clearInterval(timer);
            const s = state.scans.find((x) => x.id === id); if (s) { s.status = "COMPLETED"; s.findings = 12; }
          }
        }
      }, 350);
      return { close: () => { closed = true; clearInterval(timer); }, label: "Mock stream" };
    },
    health: () => delay(["Vulnerability worker", "Misconfiguration worker", "Secret worker", "SBOM generator"].map((name) => ({ name, status: "Not connected" as const }))),
    compare: async (projectId, baselineScanId, targetScanId) => delay({
      projectId,
      baselineScan: { scanId: baselineScanId, status: "COMPLETED", startedAt: "2026-11-27", findingsCount: 8 },
      targetScan: { scanId: targetScanId, status: "COMPLETED", startedAt: "2026-11-28", findingsCount: 10 },
      comparisonIncomplete: false,
      limitations: ["Demo mode comparison — synthetic example diff only."],
      newFindingsCount: 1,
      noLongerDetectedCount: 1,
      persistentFindingsCount: 7,
      changedFindingsCount: 0,
      addedComponentsCount: 1,
      removedComponentsCount: 0,
      updatedComponentsCount: 0,
      newlyDetected: [{ findingId: "F-1001", comparisonKey: "demo-1", title: "Example new finding", type: "VULNERABILITY", severity: "CRITICAL", cve: "CVE-DEMO-0001" }],
      noLongerDetected: [{ comparisonKey: "demo-0", title: "Example removed finding", type: "VULNERABILITY", severity: "HIGH", note: "No longer detected in target scan (remediation inferred, not directly proved)." }],
      persistent: [],
      changedFindings: [],
      addedComponents: [{ name: "log-core", version: "2.14.0", ecosystem: "maven" }],
      removedComponents: [],
      updatedComponents: [],
    }),
  },
  findings: {
    list: () => delay(state.findings), get: (id) => delay(state.findings.find((f) => f.id === id)),
    update: async (id, patch) => { const f = state.findings.find((x) => x.id === id)!; Object.assign(f, patch); return delay(f, 100); },
    intelligence: async (id) => {
      const f = state.findings.find((x) => x.id === id);
      return delay({
        findingId: id,
        cveId: f?.cve,
        scannerSeverity: f?.severity ?? "UNKNOWN",
        externalSeverity: f?.severity,
        advisoryStatus: "PUBLISHED",
        description: f?.description ?? "Mock advisory metadata for demo workspace.",
        cvssVersion: f?.cve ? "3.1" : undefined,
        cvssBaseScore: f?.severity === "CRITICAL" ? 9.8 : f?.severity === "HIGH" ? 7.5 : undefined,
        cvssVector: f?.cve ? "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" : undefined,
        cvssAuthority: f?.cve ? "DEMO-MOCK" : undefined,
        cweIds: f?.cve ? ["CWE-502"] : [],
        aliases: [],
        referenceUrls: [],
        affectedPackage: f?.packageName,
        installedVersion: f?.installedVersion,
        fixedVersions: f?.fixedVersion ? [f.fixedVersion] : [],
        fixState: f?.fixedVersion ? "FIXED" : "NO_FIX",
        epssProbability: f?.cve ? 0.42 : undefined,
        epssPercentile: f?.cve ? 0.91 : undefined,
        epssExplanation: f?.cve ? "Demo example only — EPSS estimates exploitation probability over 30 days." : "No CVE identifier present.",
        kevStatus: "NOT_LISTED",
        intelligenceSource: "DEMO_MOCK",
        freshnessStatus: "UNAVAILABLE",
      });
    },
    history: async () => delay([]),
    review: async (id, req) => {
      const f = state.findings.find((x) => x.id === id)!;
      f.status = req.status;
      return delay(f, 100);
    },
  },
  sbom: {
    get: () => delay(d.sbom),
    artifacts: () => delay([]),
    components: async (_pid, params) => {
      const all = d.sbom.components.filter((c) =>
        (!params?.search || c.name.toLowerCase().includes(params.search.toLowerCase())) &&
        (!params?.ecosystem || params.ecosystem === "All" || c.ecosystem === params.ecosystem) &&
        (!params?.dependencyType || params.dependencyType === "All" || c.dependencyType === params.dependencyType) &&
        (!params?.license || params.license === "All" || c.license === params.license) &&
        (!params?.vulnerableOnly || c.vulnerabilities > 0)
      );
      return delay({ items: all, totalCount: all.length });
    },
    dependencyGraph: async () => delay({
      scanId: "s1",
      totalComponents: d.sbom.components.length,
      displayedNodes: d.sbom.components.length,
      totalEdges: 2,
      incompleteGraph: false,
      hasCycles: false,
      truncated: false,
      limitationsNote: "Mock dependency graph — demo workspace only.",
      nodes: d.sbom.components.map((c, idx) => ({
        id: `demo-comp-${idx}`,
        name: c.name,
        version: c.version,
        ecosystem: c.ecosystem,
        dependencyType: c.dependencyType,
        license: c.license,
        vulnerabilities: c.vulnerabilities,
        fixStatus: c.fixStatus,
        depth: c.dependencyType === "direct" ? 1 : 2,
        sharedDependency: false,
        root: c.dependencyType === "direct",
        shortestPathFromRoot: [c.name + "@" + c.version],
      })),
      edges: [
        { id: "e-demo-1", source: "demo-comp-0", target: "demo-comp-2", relationshipType: "DEPENDS_ON" },
        { id: "e-demo-2", source: "demo-comp-0", target: "demo-comp-3", relationshipType: "DEPENDS_ON" },
      ],
    }),
    licenses: async () => delay({
      scanId: "s1",
      totalComponents: d.sbom.components.length,
      unknownLicenseCount: 0,
      policyDisclaimer: "Demo mode license overview only. Does not constitute legal or policy compliance advice.",
      distribution: [
        { license: "Apache-2.0", licenseSource: "DEMO", componentCount: 3, unknownLicense: false },
        { license: "MIT", licenseSource: "DEMO", componentCount: 2, unknownLicense: false },
      ],
      components: d.sbom.components,
    }),
  },
  risk: {
    get: () => delay(d.risk),
    summary: async (pid) => delay({
      projectId: pid,
      profileKey: "default-research-v1",
      profileVersionLabel: "1.0.0",
      algorithmVersion: "dcrs-v1.0",
      projectRiskIndex: 72,
      highestFindingScore: 84,
      criticalCount: 1,
      highCount: 1,
      mediumCount: 0,
      lowCount: 0,
      minimalCount: 0,
      insufficientContextCount: 0,
      acceptedExcludedCount: 0,
      falsePositiveExcludedCount: 0,
      duplicateGroupCount: 0,
      averageEvidenceCoverage: 85,
      kevListedCount: 0,
      assessedAt: new Date().toISOString(),
      topPrioritizedFindings: [],
    }),
    prioritized: async () => delay([]),
    assessmentRuns: async () => delay([]),
    reassess: async (pid) => delay({
      projectId: pid,
      profileKey: "default-research-v1",
      profileVersionLabel: "1.0.0",
      algorithmVersion: "dcrs-v1.0",
      projectRiskIndex: 72,
      highestFindingScore: 84,
      criticalCount: 1,
      highCount: 1,
      mediumCount: 0,
      lowCount: 0,
      minimalCount: 0,
      insufficientContextCount: 0,
      acceptedExcludedCount: 0,
      falsePositiveExcludedCount: 0,
      duplicateGroupCount: 0,
      averageEvidenceCoverage: 85,
      kevListedCount: 0,
      assessedAt: new Date().toISOString(),
      topPrioritizedFindings: [],
    }),
    assetContext: async (pid) => delay({
      projectId: pid,
      environmentTier: "UNKNOWN",
      businessCriticality: "UNKNOWN",
      dataSensitivity: "UNKNOWN",
      serviceImportance: "UNKNOWN",
      configured: false,
    }),
    updateAssetContext: async (pid, req) => delay({
      projectId: pid,
      ...req,
      configured: true,
      configuredAt: new Date().toISOString(),
    }),
    assetContextHistory: async () => delay([]),
    profiles: async () => delay([]),
    analytics: async () => delay({
      assessedFindingsCount: 0,
      criticalContextualCount: 0,
      highContextualCount: 0,
      mediumContextualCount: 0,
      lowContextualCount: 0,
      minimalContextualCount: 0,
      insufficientContextCount: 0,
      promotedAboveScannerSeverityCount: 0,
      demotedBelowScannerSeverityCount: 0,
      averageEvidenceCoverage: 0,
      projectSummaries: [],
    }),
    graph: () => delay(d.graph),
    dashboard: () => delay(d.dashboard),
    history: () => delay(d.history),
  },
  securityGraph: {
    getLatest: async (pid) => delay({
      snapshot: {
        id: null, runId: null, projectId: pid, scanId: null, triggerType: "DEMO", status: "COMPLETED",
        completenessStatus: "INSUFFICIENT_CONTEXT", evidenceCoveragePercent: 0, nodeCount: d.graph.nodes.length,
        edgeCount: d.graph.edges.length, potentialPathCount: 0, ambiguousEdgeCount: 0, truncatedTraversal: false,
        missingContextSummary: ["Demo mode uses illustrative static topology"], algorithmVersion: "sg-v1.0",
        pathAlgorithmVersion: "pp-v1.0", generatedAt: null,
      },
      nodes: [], edges: [], paths: [], nodesTruncated: false, totalNodesInSnapshot: 0, totalEdgesInSnapshot: 0,
    }),
    getByScan: async (_sid) => delay({
      snapshot: {
        id: null, runId: null, projectId: "demo", scanId: null, triggerType: "DEMO", status: "COMPLETED",
        completenessStatus: "INSUFFICIENT_CONTEXT", evidenceCoveragePercent: 0, nodeCount: 0, edgeCount: 0,
        potentialPathCount: 0, ambiguousEdgeCount: 0, truncatedTraversal: false, missingContextSummary: [],
        algorithmVersion: "sg-v1.0", pathAlgorithmVersion: "pp-v1.0", generatedAt: null,
      },
      nodes: [], edges: [], paths: [], nodesTruncated: false, totalNodesInSnapshot: 0, totalEdgesInSnapshot: 0,
    }),
    listSnapshots: async () => delay([]),
    getSnapshot: async (_gid) => delay({
      snapshot: {
        id: null, runId: null, projectId: "demo", scanId: null, triggerType: "DEMO", status: "COMPLETED",
        completenessStatus: "INSUFFICIENT_CONTEXT", evidenceCoveragePercent: 0, nodeCount: 0, edgeCount: 0,
        potentialPathCount: 0, ambiguousEdgeCount: 0, truncatedTraversal: false, missingContextSummary: [],
        algorithmVersion: "sg-v1.0", pathAlgorithmVersion: "pp-v1.0", generatedAt: null,
      },
      nodes: [], edges: [], paths: [], nodesTruncated: false, totalNodesInSnapshot: 0, totalEdgesInSnapshot: 0,
    }),
    getNode: async () => { throw new Error("Demo mode"); },
    getEdge: async () => { throw new Error("Demo mode"); },
    listPaths: async () => delay([]),
    getPath: async () => { throw new Error("Demo mode"); },
    compare: async () => { throw new Error("Demo mode"); },
    projectAnalytics: async (pid) => delay({
      projectId: pid, completenessStatus: "INSUFFICIENT_CONTEXT", totalSnapshots: 0, totalNodes: 0,
      totalEdges: 0, potentialPathCount: 0, highPriorityPathCount: 0, exposureNodeCount: 0,
      vulnerableComponentCount: 0, privilegedContextCount: 0, ambiguousRelationshipCount: 0,
      averageEvidenceCoverage: 0, nodeTypeDistribution: {}, relationshipTypeDistribution: {}, recentSnapshots: [],
    }),
    orgAnalytics: async () => delay({
      completenessStatus: "INSUFFICIENT_CONTEXT", totalSnapshots: 0, totalNodes: 0, totalEdges: 0,
      potentialPathCount: 0, highPriorityPathCount: 0, exposureNodeCount: 0, vulnerableComponentCount: 0,
      privilegedContextCount: 0, ambiguousRelationshipCount: 0, averageEvidenceCoverage: 0,
      nodeTypeDistribution: {}, relationshipTypeDistribution: {}, recentSnapshots: [],
    }),
    regenerate: async () => { throw new Error("Demo mode"); },
  },
  remediation: {
    list: () => delay(d.remediation),
    recommendations: async () => delay([]),
    generate: async () => delay([]),
    forFinding: async () => delay([]),
    detail: async () => { throw new Error("Demo mode"); },
    simulate: async () => { throw new Error("Demo mode"); },
    simulations: async () => delay([]),
    simulation: async () => { throw new Error("Demo mode"); },
    optimize: async () => { throw new Error("Demo mode"); },
    createPlan: async () => { throw new Error("Demo mode"); },
    plans: async () => delay([]),
    plan: async () => { throw new Error("Demo mode"); },
    addPlanItem: async () => { throw new Error("Demo mode"); },
    updatePlanItem: async () => { throw new Error("Demo mode"); },
    archivePlan: async () => { throw new Error("Demo mode"); },
    verifyPlan: async () => { throw new Error("Demo mode"); },
    history: async () => delay([]),
    analytics: async (pid) => delay({
      projectId: pid, totalActionableRecommendations: 0, knownFixCount: 0, manualReviewCount: 0,
      openPlanCount: 0, plannedActionsCount: 0, verifiedCorrectiveActionsCount: 0, failedVerificationCount: 0,
      deferredActionsCount: 0, recentHistory: [],
    }),
    orgAnalytics: async () => delay({
      totalActionableRecommendations: 0, knownFixCount: 0, manualReviewCount: 0, openPlanCount: 0,
      plannedActionsCount: 0, verifiedCorrectiveActionsCount: 0, failedVerificationCount: 0,
      deferredActionsCount: 0, recentHistory: [],
    }),
  },
  policies: {
    list: () => delay(state.policies),
    save: async (p) => { const i = state.policies.findIndex((x) => x.id === p.id); if (i >= 0) state.policies[i] = p; else state.policies.push(p); return delay(p, 100); },
    evaluate: async (projectId, environment) => {
      const open = state.findings.filter((f) => f.projectId === projectId && f.status === "OPEN");
      const rules: T.GateRuleResult[] = state.policies.filter((p) => p.enabled && (p.environment === "All" || p.environment === environment)).map((p) => {
        const hits = open.filter((f) => (p.id === "POL-CRIT" ? f.type === "VULNERABILITY" && f.severity === "CRITICAL" : f.policyId === p.id));
        return { policyId: p.id, name: p.name, blocking: p.blocking, passed: hits.length <= p.threshold, evidence: hits.length ? `Mock evidence: ${hits.map((h) => h.id).join(", ")}` : "No matching mock findings" };
      });
      const blocked = rules.some((r) => !r.passed && r.blocking); const warn = rules.some((r) => !r.passed);
      const result: T.GateResult = blocked ? "FAIL" : warn ? "WARN" : "PASS";
      const why = rules.filter((r) => !r.passed && r.blocking).map((r) => r.name);
      return delay({ result, environment, projectId, latestScan: "Demo scan " + (state.projects.find((p) => p.id === projectId)?.latestScan ?? "n/a"), rules,
        explanation: blocked ? `Deployment would be blocked in ${environment} by: ${why.join("; ")}. (Demo evaluation of mock data.)` : warn ? "Non-blocking rules failed; deployment would proceed with warnings. (Demo evaluation.)" : "All evaluated mock rules passed. (Demo evaluation.)" });
    },
    ruleRegistry: async () => delay([]),
    templates: async () => delay([]),
    listSecurityPolicies: async () => delay([]),
    exceptions: async () => delay([]),
    reviews: async () => delay([]),
    orgAnalytics: async () => delay({
      scope: "DEMO", activePolicies: 0, activePolicyVersions: 0, totalEvaluations: 0,
      passCount: 0, blockCount: 0, reviewRequiredCount: 0, incompleteEvidenceCount: 0,
      activeExceptions: 0, expiredExceptions: 0, pendingApprovals: 0, staleDecisions: 0,
      violationsByCategory: {}, topViolatedRules: [], decisionsByEnvironment: {},
    }),
  },
  reports: {
    list: () => delay(state.reports),
    create: async (r) => { const n: T.ReportItem = { ...r, id: `REP-${++seq}`, createdAt: new Date().toISOString().slice(0, 10) }; state.reports.unshift(n); return delay(n); },
  },
  notifications: {
    list: () => delay(state.notifications),
    markRead: async (id) => { const n = state.notifications.find((x) => x.id === id); if (n) n.read = true; },
    markAllRead: async () => {
      let c = 0;
      for (const n of state.notifications) { if (!n.read) { n.read = true; c += 1; } }
      return delay({ markedRead: c });
    },
  },
  cicd: {
    listIntegrations: () => delay([]),
    getIntegration: () => Promise.reject(new Error("CI/CD integrations are disabled in demo mode")),
    createIntegration: () => Promise.reject(new Error("CI/CD integrations are disabled in demo mode")),
    updateIntegration: () => Promise.reject(new Error("CI/CD integrations are disabled in demo mode")),
    enableIntegration: () => Promise.reject(new Error("CI/CD integrations are disabled in demo mode")),
    disableIntegration: () => Promise.reject(new Error("CI/CD integrations are disabled in demo mode")),
    deleteIntegration: () => Promise.reject(new Error("CI/CD integrations are disabled in demo mode")),
    listCredentials: () => delay([]),
    createCredential: () => Promise.reject(new Error("Machine credentials cannot be created in demo mode")),
    rotateCredential: () => Promise.reject(new Error("Machine credentials cannot be rotated in demo mode")),
    revokeCredential: () => Promise.reject(new Error("Machine credentials cannot be revoked in demo mode")),
    configureWebhookSecret: () => Promise.reject(new Error("Webhook secrets are disabled in demo mode")),
    listWebhookDeliveries: () => delay([]),
    listExecutions: () => delay([]),
    getExecution: () => Promise.reject(new Error("No live pipeline executions in demo mode")),
    cancelExecution: () => Promise.reject(new Error("No live pipeline executions in demo mode")),
    analytics: () => delay({
      totalIntegrations: 0, activeIntegrations: 0, verifiedIntegrations: 0,
      totalExecutions: 0, runningExecutions: 0, authorizedContinuations: 0,
      blockedExecutions: 0, reviewRequiredExecutions: 0, failedExecutions: 0,
      cancelledExecutions: 0, averageDurationMs: 0,
      outcomesByDecision: {}, executionsByEnvironment: {}, executionsByProvider: {},
    }),
  },
  admin: {
    users: () => delay(state.users),
    updateUserRole: async (userId, role) => {
      const u = state.users.find((x) => x.id === userId);
      if (!u) throw new Error("User not found (mock)");
      u.role = role;
      return delay(u, 100);
    },
    updateUserStatus: async (userId, active) => {
      const u = state.users.find((x) => x.id === userId);
      if (!u) throw new Error("User not found (mock)");
      u.active = active;
      return delay(u, 100);
    },
    audit: (filters) => {
      const rows = d.audit.filter((a) =>
        (!filters?.action || a.action.toLowerCase().includes(filters.action.toLowerCase())) &&
        (!filters?.actor || a.actor.toLowerCase().includes(filters.actor.toLowerCase())) &&
        (!filters?.result || a.result.toLowerCase() === filters.result.toLowerCase())
      );
      return delay(rows);
    },
    scannerHealth: () => delay(["Vulnerability worker", "Misconfiguration worker", "Secret worker", "SBOM generator"].map((name) => ({ name, status: "Not connected" as const }))),
    intelligenceHealth: () => delay([
      { providerKey: "TRIVY", displayName: "Trivy Offline Database", available: false, freshnessStatus: "UNAVAILABLE", recordCount: 0, attributionNotice: "Demo workspace — no offline DB attached." },
      { providerKey: "CISA_KEV", displayName: "CISA KEV Catalog", available: false, freshnessStatus: "UNAVAILABLE", recordCount: 0 },
      { providerKey: "FIRST_EPSS", displayName: "FIRST EPSS", available: false, freshnessStatus: "UNAVAILABLE", recordCount: 0 },
      { providerKey: "NVD", displayName: "NIST NVD", available: false, freshnessStatus: "UNAVAILABLE", recordCount: 0 },
      { providerKey: "OSV", displayName: "OSV.dev", available: false, freshnessStatus: "UNAVAILABLE", recordCount: 0 },
    ]),
    intelligenceHistory: () => delay([]),
    syncIntelligence: () => delay([]),
  },
};
