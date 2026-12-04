import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { GraphPage } from "@/features/graph/GraphPage";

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
    projectId: "proj-p6",
    setProjectId: vi.fn(),
    projects: [
      {
        id: "proj-p6",
        name: "edge-stack",
        environment: "Production",
        repoType: "ZIP",
        technology: "Docker",
        riskScore: 86,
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

vi.mock("@/components/graph/GraphCanvas", () => ({
  GraphCanvas: ({ graph, highlightedPathNodeIds, onSelect, onSelectEdge }: {
    graph: { nodes: { id: string; label: string }[]; edges: { id: string; type: string; certainty?: string }[] };
    highlightedPathNodeIds?: string[];
    onSelect: (id: string | null) => void;
    onSelectEdge?: (id: string | null) => void;
  }) => (
    <div data-testid="mock-graph-canvas">
      <span>canvas-nodes:{graph.nodes.length}</span>
      <span>canvas-edges:{graph.edges.length}</span>
      <span>highlighted:{highlightedPathNodeIds?.length ?? 0}</span>
      {graph.nodes[0] && (
        <button type="button" onClick={() => onSelect(graph.nodes[0].id)}>
          canvas-pick-{graph.nodes[0].id}
        </button>
      )}
      {graph.edges[0] && (
        <button type="button" onClick={() => onSelectEdge?.(graph.edges[0].id)}>
          canvas-edge-{graph.edges[0].id}
        </button>
      )}
    </div>
  ),
}));

const snap1 = {
  id: "snap-2",
  runId: "run-2",
  projectId: "proj-p6",
  scanId: "scan-1",
  sourceRevision: "stack.zip @abc12345",
  triggerType: "MANUAL_REGENERATE",
  status: "PARTIAL",
  completenessStatus: "PARTIAL",
  evidenceCoveragePercent: 75.0,
  nodeCount: 3,
  edgeCount: 2,
  potentialPathCount: 1,
  ambiguousEdgeCount: 1,
  truncatedTraversal: false,
  missingContextSummary: ["Multi-workload SBOM attribution is ambiguous"],
  algorithmVersion: "sg-v1.0",
  pathAlgorithmVersion: "pp-v1.0",
  durationMs: 42,
  generatedAt: "2026-12-04T12:00:00Z",
};

const snapOld = {
  ...snap1,
  id: "snap-1",
  runId: "run-1",
  triggerType: "INITIAL_SCAN",
  generatedAt: "2026-12-04T11:00:00Z",
};

const sampleGraph = {
  snapshot: snap1,
  nodes: [
    {
      id: "node-ing",
      stableKey: "k8s-ingress:web",
      nodeType: "INGRESS",
      legacyType: "internet" as const,
      label: "Ingress: web",
      sourceReference: "k8s.yaml",
      evidenceState: "KNOWN",
      riskLevel: "CRITICAL",
    },
    {
      id: "node-wl",
      stableKey: "workload:k8s:Deployment:api",
      nodeType: "DEPLOYMENT_WORKLOAD",
      legacyType: "container" as const,
      label: "k8s:Deployment:api",
      sourceReference: "k8s.yaml",
      evidenceState: "KNOWN",
      riskLevel: "NONE",
    },
    {
      id: "node-vuln",
      stableKey: "vuln:f1",
      nodeType: "VULNERABILITY",
      legacyType: "finding" as const,
      label: "CVE-2021-44906: minimist",
      sourceReference: "package.json",
      evidenceState: "KNOWN",
      riskLevel: "CRITICAL",
      findingId: "f1",
      contextualRiskScore: 86.0,
      lowerBoundScore: 80.0,
      upperBoundScore: 92.0,
      evidenceCoveragePercent: 90.0,
    },
  ],
  edges: [
    {
      id: "edge-1",
      source: "node-ing",
      target: "node-wl",
      relationshipType: "ROUTES_TO",
      traversable: true,
      evidenceReference: "k8s.yaml",
      evidenceCertainty: "CONFIRMED",
      evidenceTimestamp: "2026-12-04T12:00:00Z",
      derivationMethod: "K8S_SELECTOR_MATCH",
      algorithmVersion: "sg-v1.0",
      explanation: "Ingress routes to web workload",
    },
    {
      id: "edge-2",
      source: "node-wl",
      target: "node-vuln",
      relationshipType: "AMBIGUOUS_ASSOCIATION",
      traversable: true,
      evidenceReference: "package.json",
      evidenceCertainty: "AMBIGUOUS",
      evidenceTimestamp: "2026-12-04T12:00:00Z",
      derivationMethod: "MULTI_WORKLOAD_UNATTRIBUTED",
      algorithmVersion: "sg-v1.0",
      explanation: "Multi-workload attribution ambiguity",
    },
  ],
  paths: [
    {
      id: "path-1",
      snapshotId: "snap-2",
      projectId: "proj-p6",
      scanId: "scan-1",
      title: "Ingress: web → CVE-2021-44906: minimist",
      startNodeId: "node-ing",
      targetNodeId: "node-vuln",
      hopCount: 2,
      priorityScore: 86.0,
      priorityTier: "CRITICAL",
      maxUniqueFindingDcrs: 86.0,
      uniqueFindingCount: 1,
      kevFindingCount: 1,
      hasExposureEvidence: true,
      hasPrivilegeEvidence: false,
      assetCriticalityTier: "CRITICAL",
      relationshipCoveragePercent: 50.0,
      overallCertainty: "AMBIGUOUS",
      missingContext: ["Binary-to-container SBOM attribution unclear"],
      limitationsNote: "Static analysis candidate path only; runtime reachability is not proven.",
      explanation: "Candidate multi-hop exposure relationship.",
      priorityRationale: "Anchored at highest unique finding DCRS score 86.00/100.",
      pathAlgorithmVersion: "pp-v1.0",
      steps: [
        { stepOrder: 1, nodeId: "node-ing", nodeLabel: "Ingress: web", nodeType: "INGRESS", stepSummary: "Entry exposure" },
        { stepOrder: 2, nodeId: "node-wl", nodeLabel: "k8s:Deployment:api", nodeType: "DEPLOYMENT_WORKLOAD", edgeId: "edge-1", relationshipType: "ROUTES_TO", edgeCertainty: "CONFIRMED", stepSummary: "Routes to workload" },
        { stepOrder: 3, nodeId: "node-vuln", nodeLabel: "CVE-2021-44906: minimist", nodeType: "VULNERABILITY", edgeId: "edge-2", relationshipType: "AMBIGUOUS_ASSOCIATION", edgeCertainty: "AMBIGUOUS", stepSummary: "Ambiguous link" },
      ],
    },
  ],
  nodesTruncated: false,
  totalNodesInSnapshot: 3,
  totalEdgesInSnapshot: 2,
};

const mocks = vi.hoisted(() => ({
  listSnapshots: vi.fn(),
  getSnapshot: vi.fn(),
  getLatest: vi.fn(),
  getNode: vi.fn(),
  getEdge: vi.fn(),
  compare: vi.fn(),
  regenerate: vi.fn(),
  legacyGraph: vi.fn(),
}));

vi.mock("@/services/adapters", () => ({
  api: {
    risk: { graph: mocks.legacyGraph },
    securityGraph: {
      listSnapshots: mocks.listSnapshots,
      getSnapshot: mocks.getSnapshot,
      getLatest: mocks.getLatest,
      getNode: mocks.getNode,
      getEdge: mocks.getEdge,
      compare: mocks.compare,
      regenerate: mocks.regenerate,
    },
  },
}));

function renderWithClient(ui: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Phase 6 Security Relationship Graph UI", () => {
  beforeEach(() => {
    demoFlag = false;
    vi.clearAllMocks();
    mocks.listSnapshots.mockResolvedValue([snap1, snapOld]);
    mocks.getSnapshot.mockResolvedValue(sampleGraph);
    mocks.getLatest.mockResolvedValue(sampleGraph);
    mocks.getNode.mockResolvedValue({
      node: sampleGraph.nodes[0],
      incomingEdges: [],
      outgoingEdges: [sampleGraph.edges[0]],
      evidence: [
        {
          id: "ev-1",
          nodeId: "node-ing",
          sourceFile: "k8s.yaml",
          lineStart: 42,
          evidenceKind: "K8S_INGRESS",
          certainty: "CONFIRMED",
          summary: "Ingress routes public traffic",
          recordedAt: "2026-12-04T12:00:00Z",
        },
      ],
    });
    mocks.getEdge.mockResolvedValue({
      edge: sampleGraph.edges[1],
      sourceNode: sampleGraph.nodes[1],
      targetNode: sampleGraph.nodes[2],
      evidence: [],
    });
    mocks.compare.mockResolvedValue({
      baselineSnapshot: snapOld,
      targetSnapshot: snap1,
      comparisonWarning: false,
      addedNodesCount: 1,
      removedNodesCount: 0,
      changedNodesCount: 0,
      addedEdgesCount: 1,
      removedEdgesCount: 0,
      changedEdgesCount: 0,
      newPathsCount: 1,
      removedPathsCount: 0,
      interpretationNote: "Paths no longer identified may reflect resolved findings or missing context.",
      nodeChanges: [],
      edgeChanges: [],
      pathChanges: [],
    });
  });

  it("renders Phase 6 snapshot completeness, path explorer, comparison, and node evidence drawer in backend mode", async () => {
    renderWithClient(<GraphPage />);

    expect(await screen.findByText("Security Relationship Graph")).toBeInTheDocument();
    expect(await screen.findByText(/Static Analysis Boundary/i)).toBeInTheDocument();
    expect(screen.getByText("PARTIAL")).toBeInTheDocument();
    expect(screen.getByText("Potential Path Explorer")).toBeInTheDocument();

    fireEvent.click(screen.getByText("Ingress: web → CVE-2021-44906: minimist"));
    expect(await screen.findByText(/Selected Potential Path: Ingress: web/i)).toBeInTheDocument();
    expect(screen.getByText(/Priority Rationale \(pp-v1\.0\):/i)).toBeInTheDocument();
    expect(screen.getByText("highlighted:3")).toBeInTheDocument();

    fireEvent.click(screen.getByText("canvas-pick-node-ing"));
    await waitFor(() => expect(mocks.getNode).toHaveBeenCalledWith("snap-2", "node-ing"));
    expect(await screen.findByText(/Ingress routes public traffic/i)).toBeInTheDocument();

    fireEvent.click(screen.getByText("Compare Snapshots"));
    await waitFor(() => expect(mocks.compare).toHaveBeenCalledWith("proj-p6", "snap-1", "snap-2"));
    expect(await screen.findByText("No Longer Identified")).toBeInTheDocument();
  });

  it("shows empty guidance state gracefully when no snapshot exists", async () => {
    mocks.listSnapshots.mockResolvedValue([]);
    mocks.getLatest.mockResolvedValue({
      snapshot: { ...snap1, id: null, completenessStatus: "INSUFFICIENT_CONTEXT", missingContextSummary: ["No completed scan exists yet."] },
      nodes: [],
      edges: [],
      paths: [],
      nodesTruncated: false,
      totalNodesInSnapshot: 0,
      totalEdgesInSnapshot: 0,
    });

    renderWithClient(<GraphPage />);
    expect(await screen.findByText("No security relationship graph generated yet")).toBeInTheDocument();
  });

  it("preserves demo mode illustrative graph view without calling backend snapshot endpoints", async () => {
    demoFlag = true;
    mocks.legacyGraph.mockResolvedValue({
      nodes: [{ id: "n1", label: "Internet", type: "internet", risk: "critical" }],
      edges: [],
    });

    renderWithClient(<GraphPage />);
    expect(await screen.findByText(/Mock topology — illustrative relationships/i)).toBeInTheDocument();
    expect(mocks.listSnapshots).not.toHaveBeenCalled();
  });
});
