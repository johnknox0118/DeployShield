import { useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import type { Core } from "cytoscape";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { GitCompare, Maximize2, RefreshCw, RotateCcw, Scan, ShieldAlert, ZoomIn, ZoomOut } from "lucide-react";
import { useAuth, useProject } from "@/app/providers";
import { GraphCanvas, type GraphMode } from "@/components/graph/GraphCanvas";
import { Card, DataTable, Drawer, MetricCard, PageHeader, QueryState, SearchInput, cx } from "@/components/ui";
import { api } from "@/services/adapters";
import type {
  PotentialSecurityPath,
  SecurityGraph,
  SecurityGraphEdgeItem,
  SecurityGraphNodeItem,
} from "@/types";

const RISKS = ["critical", "high", "medium", "low", "none"];
const MODES: GraphMode[] = ["Topology", "Risk Path", "Dependency", "Exposure"];
const ALL_LEGACY_TYPES = ["internet", "endpoint", "service", "container", "dependency", "secret", "identity", "database", "file", "finding"];

function completenessBadgeClass(status: string): string {
  if (status === "COMPLETE_WITHIN_SUPPORTED_SCOPE") return "border-success/40 bg-success/10 text-success";
  if (status === "PARTIAL") return "border-warning/40 bg-warning/10 text-warning";
  return "border-danger/40 bg-danger/10 text-danger";
}

function tierBadgeClass(tier: string): string {
  switch (tier) {
    case "CRITICAL": return "border-sev-critical/50 bg-sev-critical/10 text-sev-critical";
    case "HIGH": return "border-sev-high/50 bg-sev-high/10 text-sev-high";
    case "MEDIUM": return "border-sev-medium/50 bg-sev-medium/10 text-sev-medium";
    case "LOW": return "border-sev-low/50 bg-sev-low/10 text-sev-low";
    default: return "border-line bg-elevated text-muted";
  }
}

export function BackendSecurityGraphView() {
  const { projectId } = useProject();
  const { can } = useAuth();
  const qc = useQueryClient();
  const canModify = can("scan:start") || can("project:create");

  const [selectedSnapshotId, setSelectedSnapshotId] = useState<string>("");
  const [compareBaselineId, setCompareBaselineId] = useState<string>("");
  const [compareTargetId, setCompareTargetId] = useState<string>("");
  const [showCompare, setShowCompare] = useState(false);

  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [selectedPathId, setSelectedPathId] = useState<string | null>(null);
  const [focusId, setFocusId] = useState<string | null>(null);
  const [full, setFull] = useState(false);
  const [mode, setMode] = useState<GraphMode>("Topology");
  const [search, setSearch] = useState("");
  const [risks, setRisks] = useState<string[]>(RISKS);
  const [nodeTypeFilter, setNodeTypeFilter] = useState<string>("ALL");
  const [certaintyFilter, setCertaintyFilter] = useState<string>("ALL");
  const cy = useRef<Core | null>(null);

  const snapshotsQ = useQuery({
    queryKey: ["security-graph-snapshots", projectId],
    queryFn: () => api.securityGraph!.listSnapshots(projectId),
    enabled: !!projectId && !!api.securityGraph,
  });

  const activeGraphId = selectedSnapshotId || (snapshotsQ.data?.[0]?.id ?? "");

  const graphQ = useQuery({
    queryKey: ["security-graph-snapshot", projectId, activeGraphId],
    queryFn: () => (activeGraphId
      ? api.securityGraph!.getSnapshot(activeGraphId, 500)
      : api.securityGraph!.getLatest(projectId, 500)),
    enabled: !!projectId && !!api.securityGraph,
  });

  const resolvedSnapshotId = graphQ.data?.snapshot?.id ?? "";

  const nodeDetailQ = useQuery({
    queryKey: ["security-graph-node", resolvedSnapshotId, selectedNodeId],
    queryFn: () => api.securityGraph!.getNode(resolvedSnapshotId, selectedNodeId!),
    enabled: !!resolvedSnapshotId && !!selectedNodeId && !!api.securityGraph,
  });

  const edgeDetailQ = useQuery({
    queryKey: ["security-graph-edge", resolvedSnapshotId, selectedEdgeId],
    queryFn: () => api.securityGraph!.getEdge(resolvedSnapshotId, selectedEdgeId!),
    enabled: !!resolvedSnapshotId && !!selectedEdgeId && !!api.securityGraph,
  });

  const compareBaseline = compareBaselineId || (snapshotsQ.data && snapshotsQ.data.length > 1 ? snapshotsQ.data[1]?.id ?? "" : "");
  const compareTarget = compareTargetId || (snapshotsQ.data && snapshotsQ.data.length > 0 ? snapshotsQ.data[0]?.id ?? "" : "");

  const compareQ = useQuery({
    queryKey: ["security-graph-compare", projectId, compareBaseline, compareTarget],
    queryFn: () => api.securityGraph!.compare(projectId, compareBaseline, compareTarget),
    enabled: showCompare && !!projectId && !!compareBaseline && !!compareTarget && compareBaseline !== compareTarget && !!api.securityGraph,
  });

  const regenerateM = useMutation({
    mutationFn: () => api.securityGraph!.regenerate(projectId),
    onSuccess: (res) => {
      if (res.snapshot?.id) setSelectedSnapshotId(res.snapshot.id);
      setSelectedPathId(null);
      setSelectedNodeId(null);
      setSelectedEdgeId(null);
      qc.invalidateQueries({ queryKey: ["security-graph-snapshots", projectId] });
      qc.invalidateQueries({ queryKey: ["security-graph-snapshot", projectId] });
      qc.invalidateQueries({ queryKey: ["security-graph-org-analytics"] });
    },
  });

  const rawNodes: SecurityGraphNodeItem[] = graphQ.data?.nodes ?? [];
  const rawEdges: SecurityGraphEdgeItem[] = graphQ.data?.edges ?? [];
  const rawPaths: PotentialSecurityPath[] = graphQ.data?.paths ?? [];

  const availableNodeTypes = useMemo(
    () => Array.from(new Set(rawNodes.map((n) => n.nodeType))).sort(),
    [rawNodes],
  );

  const activeLegacyTypes = useMemo(() => {
    if (nodeTypeFilter === "ALL") return ALL_LEGACY_TYPES;
    return Array.from(new Set(rawNodes.filter((n) => n.nodeType === nodeTypeFilter).map((n) => n.legacyType)));
  }, [rawNodes, nodeTypeFilter]);

  const filteredEdges = useMemo(() => {
    if (certaintyFilter === "CONFIRMED") {
      return rawEdges.filter((e) => e.evidenceCertainty === "CONFIRMED");
    }
    if (certaintyFilter === "AMBIGUOUS") {
      return rawEdges.filter((e) => e.evidenceCertainty !== "CONFIRMED");
    }
    return rawEdges;
  }, [rawEdges, certaintyFilter]);

  const canvasGraph: SecurityGraph = useMemo(() => ({
    nodes: rawNodes.map((n) => ({
      id: n.id,
      label: n.label,
      type: n.legacyType,
      risk: (["critical", "high", "medium", "low"].includes(n.riskLevel.toLowerCase())
        ? n.riskLevel.toLowerCase()
        : "none") as SecurityGraph["nodes"][number]["risk"],
      detail: n.sourceReference ?? n.nodeType,
    })),
    edges: filteredEdges.map((e) => ({
      id: e.id,
      source: e.source,
      target: e.target,
      type: e.relationshipType.toLowerCase(),
      certainty: e.evidenceCertainty,
    })),
  }), [rawNodes, filteredEdges]);

  const selectedPath = useMemo(
    () => rawPaths.find((p) => p.id === selectedPathId) ?? null,
    [rawPaths, selectedPathId],
  );

  const highlightedPathNodeIds = useMemo(
    () => (selectedPath ? selectedPath.steps.map((s) => s.nodeId) : undefined),
    [selectedPath],
  );

  const highlightedPathEdgeIds = useMemo(
    () => (selectedPath ? selectedPath.steps.map((s) => s.edgeId).filter((x): x is string => !!x) : undefined),
    [selectedPath],
  );

  const flipRisk = (r: string) => {
    setRisks((prev) => (prev.includes(r) ? prev.filter((x) => x !== r) : [...prev, r]));
  };

  const resetView = () => {
    setMode("Topology");
    setSearch("");
    setRisks(RISKS);
    setNodeTypeFilter("ALL");
    setCertaintyFilter("ALL");
    setFocusId(null);
    setSelectedPathId(null);
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
    cy.current?.fit(undefined, 30);
  };

  if (!projectId) {
    return (
      <>
        <PageHeader title="Security Relationship Graph" subtitle="Select or create a project to view its security graph" />
        <Card>
          <p className="text-[13px] text-muted">Choose a project from the project switcher above to inspect its immutable security relationship graphs and potential paths.</p>
        </Card>
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Security Relationship Graph"
        subtitle="Evidence-based static relationship graph and bounded potential security paths from PostgreSQL"
        actions={
          <div className="flex flex-wrap gap-2">
            {(snapshotsQ.data?.length ?? 0) >= 2 && (
              <button
                type="button"
                className="btn"
                onClick={() => setShowCompare((s) => !s)}
                aria-pressed={showCompare}
              >
                <GitCompare size={15} className="mr-1 inline" />
                {showCompare ? "Hide Comparison" : "Compare Snapshots"}
              </button>
            )}
            {canModify && (
              <button
                type="button"
                className="btn btn-primary"
                disabled={regenerateM.isPending}
                onClick={() => regenerateM.mutate()}
              >
                <RefreshCw size={15} className={cx("mr-1 inline", regenerateM.isPending && "animate-spin")} />
                {regenerateM.isPending ? "Generating…" : "Regenerate Graph"}
              </button>
            )}
            <Link className="btn" to="/app/risk">Contextual Risk</Link>
          </div>
        }
      />

      {regenerateM.error && (
        <div role="alert" className="mb-3 rounded-lg border border-danger/40 bg-danger/10 p-3 text-[13px] text-danger">
          {(regenerateM.error as Error).message || "Could not regenerate security graph."}
        </div>
      )}

      <QueryState q={graphQ}>
        {(resp) => {
          const snap = resp.snapshot;
          const hasSnapshot = !!snap?.id && resp.nodes.length > 0;
          if (!hasSnapshot) {
            return (
              <Card>
                <div className="space-y-3">
                  <div className="flex items-center gap-2">
                    <ShieldAlert size={18} className="text-brand" />
                    <h2 className="font-medium">No security relationship graph generated yet</h2>
                  </div>
                  <p className="text-[13px] text-muted">
                    {snap?.missingContextSummary?.[0] ?? "Run a real scan on a project source archive or repository to construct its Phase 6 security relationship graph and potential path analysis."}
                  </p>
                  <div className="flex flex-wrap gap-2">
                    {canModify && <Link className="btn btn-primary" to="/app/scans/new">Run Security Scan</Link>}
                    {canModify && (
                      <button type="button" className="btn" disabled={regenerateM.isPending} onClick={() => regenerateM.mutate()}>
                        Try Regenerating From Latest Scan
                      </button>
                    )}
                  </div>
                </div>
              </Card>
            );
          }

          const relRows = filteredEdges.map((e) => {
            const srcNode = resp.nodes.find((n) => n.id === e.source);
            const tgtNode = resp.nodes.find((n) => n.id === e.target);
            return {
              id: e.id,
              source: srcNode?.label ?? e.source,
              rel: e.relationshipType,
              target: tgtNode?.label ?? e.target,
              certainty: e.evidenceCertainty,
              traversable: e.traversable ? "Traversable" : "Context",
              method: e.derivationMethod,
            };
          });

          return (
            <div className={cx("flex flex-col gap-3", full && "fixed inset-0 z-40 overflow-y-auto bg-app p-4")}>
              <div role="note" className="rounded-lg border border-info/40 bg-info/10 px-3 py-2 text-[12px] text-ink">
                <strong>Static Analysis Boundary:</strong> Relationships and potential security paths are derived strictly from static configuration, source artifacts, CycloneDX SBOM, and DCRS evidence. Potential paths highlight priority review targets and do <em>not</em> prove runtime reachability or exploitability.
              </div>

              <div className="grid grid-cols-2 gap-3 lg:grid-cols-6">
                <MetricCard label="Nodes" value={resp.totalNodesInSnapshot} hint={resp.nodesTruncated ? `Showing ${resp.nodes.length}` : snap.algorithmVersion} />
                <MetricCard label="Directed Edges" value={resp.totalEdgesInSnapshot} hint={`${snap.ambiguousEdgeCount} uncertain/ambiguous`} />
                <MetricCard label="Potential Paths" value={snap.potentialPathCount} hint={snap.truncatedTraversal ? "Traversal bounded" : snap.pathAlgorithmVersion} />
                <MetricCard label="Evidence Coverage" value={`${Number(snap.evidenceCoveragePercent ?? 0).toFixed(1)}%`} />
                <MetricCard label="Trigger" value={snap.triggerType} hint={snap.sourceRevision ?? "Snapshot"} />
                <Card>
                  <div className="text-[11px] uppercase tracking-wide text-muted">Completeness</div>
                  <div className="mt-1">
                    <span className={cx("inline-block rounded-full border px-2 py-0.5 text-[11px] font-medium", completenessBadgeClass(snap.completenessStatus))}>
                      {snap.completenessStatus}
                    </span>
                  </div>
                  <div className="mt-1 text-[11px] text-muted">
                    {snap.generatedAt ? snap.generatedAt.slice(0, 19).replace("T", " ") : ""}
                  </div>
                </Card>
              </div>

              {(snapshotsQ.data?.length ?? 0) > 0 && (
                <Card>
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <label htmlFor="snapshot-select" className="text-[12px] font-medium text-muted">Immutable Snapshot:</label>
                      <select
                        id="snapshot-select"
                        value={resolvedSnapshotId}
                        onChange={(e) => {
                          setSelectedSnapshotId(e.target.value);
                          setSelectedPathId(null);
                          setSelectedNodeId(null);
                          setSelectedEdgeId(null);
                        }}
                        className="rounded-md border border-line bg-surface px-2.5 py-1 text-[12px] text-ink"
                      >
                        {(snapshotsQ.data ?? []).map((s, idx) => (
                          <option key={s.id ?? idx} value={s.id ?? ""}>
                            {s.generatedAt ? s.generatedAt.slice(0, 19).replace("T", " ") : "Snapshot"} · {s.triggerType} · {s.nodeCount} nodes / {s.potentialPathCount} paths
                          </option>
                        ))}
                      </select>
                    </div>
                    {snap.missingContextSummary && snap.missingContextSummary.length > 0 && (
                      <details className="text-[12px]">
                        <summary className="cursor-pointer font-medium text-warning">
                          Missing context ({snap.missingContextSummary.length})
                        </summary>
                        <ul className="mt-1 list-disc pl-4 text-muted">
                          {snap.missingContextSummary.map((m, i) => <li key={i}>{m}</li>)}
                        </ul>
                      </details>
                    )}
                  </div>
                </Card>
              )}

              {showCompare && (snapshotsQ.data?.length ?? 0) >= 2 && (
                <Card>
                  <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
                    <h2 className="font-medium">Snapshot Comparison (Immutable Baseline vs Target)</h2>
                    <div className="flex flex-wrap items-center gap-2 text-[12px]">
                      <label className="text-muted">Baseline:</label>
                      <select
                        aria-label="Baseline snapshot"
                        value={compareBaseline}
                        onChange={(e) => setCompareBaselineId(e.target.value)}
                        className="rounded border border-line bg-surface px-2 py-1 text-ink"
                      >
                        {(snapshotsQ.data ?? []).map((s, i) => (
                          <option key={`base-${s.id ?? i}`} value={s.id ?? ""}>
                            {s.generatedAt?.slice(0, 19).replace("T", " ")} ({s.triggerType})
                          </option>
                        ))}
                      </select>
                      <label className="text-muted">Target:</label>
                      <select
                        aria-label="Target snapshot"
                        value={compareTarget}
                        onChange={(e) => setCompareTargetId(e.target.value)}
                        className="rounded border border-line bg-surface px-2 py-1 text-ink"
                      >
                        {(snapshotsQ.data ?? []).map((s, i) => (
                          <option key={`tgt-${s.id ?? i}`} value={s.id ?? ""}>
                            {s.generatedAt?.slice(0, 19).replace("T", " ")} ({s.triggerType})
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>
                  {compareBaseline === compareTarget ? (
                    <p className="text-[13px] text-muted">Select two distinct immutable snapshots to compute structural and path differences.</p>
                  ) : (
                    <QueryState q={compareQ}>
                      {(cmp) => (
                        <div className="space-y-3">
                          {cmp.comparisonWarning && cmp.comparisonWarningMessage && (
                            <div className="rounded-md border border-warning/40 bg-warning/10 p-2 text-[12px] text-warning">
                              {cmp.comparisonWarningMessage}
                            </div>
                          )}
                          <div className="grid grid-cols-2 gap-2 text-[12px] sm:grid-cols-4">
                            <div className="rounded border border-line p-2"><div className="text-muted">Nodes Δ</div><div className="mono">+{cmp.addedNodesCount} / -{cmp.removedNodesCount} / ~{cmp.changedNodesCount}</div></div>
                            <div className="rounded border border-line p-2"><div className="text-muted">Edges Δ</div><div className="mono">+{cmp.addedEdgesCount} / -{cmp.removedEdgesCount} / ~{cmp.changedEdgesCount}</div></div>
                            <div className="rounded border border-line p-2"><div className="text-muted">New Potential Paths</div><div className="mono text-danger">+{cmp.newPathsCount}</div></div>
                            <div className="rounded border border-line p-2"><div className="text-muted">No Longer Identified</div><div className="mono text-success">{cmp.removedPathsCount}</div></div>
                          </div>
                          <p className="text-[12px] text-muted">{cmp.interpretationNote}</p>
                        </div>
                      )}
                    </QueryState>
                  )}
                </Card>
              )}

              <div className="glass space-y-2 rounded-xl p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <div role="group" aria-label="Graph mode" className="flex flex-wrap gap-1">
                    {MODES.map((m) => (
                      <button
                        key={m}
                        type="button"
                        aria-pressed={mode === m}
                        onClick={() => setMode(m)}
                        className={cx("rounded-md border px-2 py-1 text-[12px]", mode === m ? "border-brand bg-brand/10 text-brand" : "border-line text-muted")}
                      >
                        {m}
                      </button>
                    ))}
                  </div>
                  <SearchInput label="Search nodes" value={search} onChange={setSearch} />
                  <select
                    aria-label="Filter by node type"
                    value={nodeTypeFilter}
                    onChange={(e) => setNodeTypeFilter(e.target.value)}
                    className="rounded-md border border-line bg-surface px-2 py-1 text-[12px] text-ink"
                  >
                    <option value="ALL">All Node Types ({availableNodeTypes.length})</option>
                    {availableNodeTypes.map((nt) => <option key={nt} value={nt}>{nt}</option>)}
                  </select>
                  <select
                    aria-label="Filter by edge certainty"
                    value={certaintyFilter}
                    onChange={(e) => setCertaintyFilter(e.target.value)}
                    className="rounded-md border border-line bg-surface px-2 py-1 text-[12px] text-ink"
                  >
                    <option value="ALL">All Certainties</option>
                    <option value="CONFIRMED">Confirmed Edges Only</option>
                    <option value="AMBIGUOUS">Uncertain / Ambiguous Only</option>
                  </select>
                  <button type="button" className="btn px-2" aria-label="Zoom in" onClick={() => cy.current?.zoom(cy.current.zoom() * 1.25)}><ZoomIn size={16} /></button>
                  <button type="button" className="btn px-2" aria-label="Zoom out" onClick={() => cy.current?.zoom(cy.current.zoom() * 0.8)}><ZoomOut size={16} /></button>
                  <button type="button" className="btn px-2" aria-label="Fit to screen" onClick={() => cy.current?.fit(undefined, 30)}><Scan size={16} /></button>
                  <button type="button" className="btn px-2" aria-label="Reset graph" onClick={resetView}><RotateCcw size={16} /></button>
                  <button type="button" className="btn px-2" aria-label={full ? "Exit full screen" : "Full screen"} onClick={() => setFull(!full)}><Maximize2 size={16} /></button>
                  {selectedPath && (
                    <button type="button" className="btn border-brand text-brand" onClick={() => setSelectedPathId(null)}>
                      Clear Path Highlight
                    </button>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Risk level filter">
                  <span className="mr-1 text-[11px] text-muted">Risk:</span>
                  {RISKS.map((r) => (
                    <button
                      key={r}
                      type="button"
                      aria-pressed={risks.includes(r)}
                      onClick={() => flipRisk(r)}
                      className={cx("rounded-md border px-2 py-0.5 text-[11px] capitalize", risks.includes(r) ? "border-brand bg-brand/10 text-brand" : "border-line text-muted")}
                    >
                      {r}
                    </button>
                  ))}
                  {selectedNodeId && (
                    <button type="button" className="btn ml-auto h-7 text-[12px]" onClick={() => setFocusId(focusId ? null : selectedNodeId)}>
                      {focusId ? "Clear Focus" : "Focus Neighbors"}
                    </button>
                  )}
                </div>
              </div>

              <div className="grid gap-3 lg:grid-cols-[1fr_360px]">
                <div className="glass-strong overflow-hidden rounded-ds" style={{ height: full ? "62vh" : 540 }}>
                  <GraphCanvas
                    graph={canvasGraph}
                    onSelect={(id) => { setSelectedEdgeId(null); setSelectedNodeId(id); }}
                    onSelectEdge={(id) => { setSelectedNodeId(null); setSelectedEdgeId(id); }}
                    mode={mode}
                    search={search}
                    types={activeLegacyTypes}
                    risks={risks}
                    focusId={focusId}
                    highlightedPathNodeIds={highlightedPathNodeIds}
                    highlightedPathEdgeIds={highlightedPathEdgeIds}
                    cyRef={cy}
                  />
                </div>

                <Card>
                  <div className="mb-2 flex items-center justify-between">
                    <h2 className="font-medium">Potential Path Explorer</h2>
                    <span className="mono text-[11px] text-muted">{rawPaths.length} paths</span>
                  </div>
                  {rawPaths.length === 0 ? (
                    <p className="text-[13px] text-muted">No bounded traversable potential security paths were identified in this snapshot.</p>
                  ) : (
                    <ul className="max-h-[480px] space-y-2 overflow-y-auto pr-1" aria-label="Potential security paths">
                      {rawPaths.map((p) => {
                        const active = p.id === selectedPathId;
                        return (
                          <li key={p.id}>
                            <button
                              type="button"
                              onClick={() => setSelectedPathId(active ? null : p.id)}
                              className={cx(
                                "w-full rounded-lg border p-2.5 text-left transition-colors",
                                active ? "border-brand bg-brand/10" : "border-line bg-surface hover:border-brand/50",
                              )}
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span className={cx("rounded border px-1.5 py-0.5 text-[10px] font-medium", tierBadgeClass(p.priorityTier))}>
                                  {p.priorityTier} · {Number(p.priorityScore).toFixed(1)}
                                </span>
                                <span className="mono text-[11px] text-muted">{p.hopCount} hops · {p.overallCertainty}</span>
                              </div>
                              <div className="mt-1 text-[12px] font-medium text-ink">{p.title}</div>
                              <div className="mt-1 text-[11px] text-muted">{p.priorityRationale}</div>
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </Card>
              </div>

              {selectedPath && (
                <Card>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="font-medium">Selected Potential Path: {selectedPath.title}</h3>
                    <span className={cx("rounded border px-2 py-0.5 text-[11px] font-medium", tierBadgeClass(selectedPath.priorityTier))}>
                      {selectedPath.priorityTier} Priority ({Number(selectedPath.priorityScore).toFixed(2)})
                    </span>
                  </div>
                  <p className="mt-1 text-[12px] text-muted">{selectedPath.explanation}</p>
                  <div className="mt-2 rounded border border-line bg-elevated p-2 text-[12px]">
                    <strong>Priority Rationale ({selectedPath.pathAlgorithmVersion}):</strong> {selectedPath.priorityRationale}
                    <div className="mt-1 text-muted">{selectedPath.limitationsNote}</div>
                  </div>
                  <ol className="mt-3 space-y-1 text-[12px]">
                    {selectedPath.steps.map((st) => (
                      <li key={st.stepOrder} className="flex flex-wrap items-center gap-2 rounded border border-line/60 px-2 py-1">
                        <span className="mono font-medium text-brand">#{st.stepOrder}</span>
                        {st.relationshipType && (
                          <span className="rounded bg-elevated px-1.5 py-0.5 text-[11px] text-muted">
                            —[{st.relationshipType}{st.edgeCertainty && st.edgeCertainty !== "CONFIRMED" ? ` · ${st.edgeCertainty}` : ""}]→
                          </span>
                        )}
                        <button type="button" className="font-medium text-ink underline" onClick={() => setSelectedNodeId(st.nodeId)}>
                          {st.nodeLabel}
                        </button>
                        <span className="text-[11px] text-muted">({st.nodeType})</span>
                      </li>
                    ))}
                  </ol>
                </Card>
              )}

              <section className="glass-strong rounded-ds p-3">
                <h2 className="mb-2 font-medium">Relationships &amp; Keyboard Node Index</h2>
                <p className="mb-2 text-[12px] text-muted">
                  Solid edges indicate confirmed manifest/SBOM evidence; dashed edges indicate ambiguous, inferred, or uncertain static relationships.
                </p>
                <DataTable
                  caption="Security graph relationships"
                  pageSize={8}
                  rows={relRows}
                  rowKey={(r) => r.id}
                  columns={[
                    { key: "s", header: "Source", render: (r) => <span className="mono text-[12px]">{r.source}</span> },
                    { key: "r", header: "Relationship", render: (r) => <button type="button" className="text-brand underline" onClick={() => setSelectedEdgeId(r.id)}>{r.rel}</button> },
                    { key: "t", header: "Target", render: (r) => <span className="mono text-[12px]">{r.target}</span> },
                    { key: "c", header: "Certainty", render: (r) => r.certainty },
                    { key: "m", header: "Derivation", render: (r) => r.method },
                  ]}
                />
                <ul className="mt-3 flex flex-wrap gap-1" aria-label="Select a node">
                  {resp.nodes.slice(0, 80).map((n) => (
                    <li key={n.id}>
                      <button type="button" className="btn h-7 text-[11px]" onClick={() => setSelectedNodeId(n.id)}>
                        {n.label} ({n.nodeType})
                      </button>
                    </li>
                  ))}
                </ul>
              </section>

              <Drawer open={!!selectedNodeId} onClose={() => setSelectedNodeId(null)} title={nodeDetailQ.data?.node?.label ?? "Node Evidence"}>
                <QueryState q={nodeDetailQ}>
                  {(nd) => (
                    <div className="space-y-3 text-[13px]">
                      <dl className="grid grid-cols-[130px_1fr] gap-2">
                        <dt className="text-muted">Node Type</dt><dd className="mono">{nd.node.nodeType}</dd>
                        <dt className="text-muted">Evidence State</dt><dd>{nd.node.evidenceState}</dd>
                        <dt className="text-muted">Risk Level</dt><dd>{nd.node.riskLevel}</dd>
                        <dt className="text-muted">Source Ref</dt><dd className="mono break-all">{nd.node.sourceReference ?? "—"}</dd>
                        {nd.node.contextualRiskScore !== undefined && (
                          <>
                            <dt className="text-muted">DCRS Score</dt>
                            <dd className="mono">
                              {nd.node.contextualRiskScore} (interval {nd.node.lowerBoundScore}–{nd.node.upperBoundScore} · coverage {nd.node.evidenceCoveragePercent}%)
                            </dd>
                          </>
                        )}
                      </dl>
                      {nd.node.findingId && (
                        <div className="flex flex-wrap gap-2">
                          <Link className="btn btn-primary" to="/app/findings">Inspect Finding</Link>
                          <Link className="btn" to="/app/risk">View DCRS Breakdown</Link>
                        </div>
                      )}
                      <div>
                        <h3 className="font-medium">Supporting Evidence ({nd.evidence.length})</h3>
                        {nd.evidence.length === 0 ? (
                          <p className="mt-1 text-muted">Node derived from scan inventory and structural references.</p>
                        ) : (
                          <ul className="mt-1 space-y-1">
                            {nd.evidence.map((ev) => (
                              <li key={ev.id} className="rounded border border-line p-2 text-[12px]">
                                <div className="font-medium">{ev.evidenceKind} · {ev.certainty}</div>
                                <div className="text-muted">{ev.summary}</div>
                                {ev.sourceFile && <div className="mono text-[11px] text-muted">{ev.sourceFile}{ev.lineStart ? `:${ev.lineStart}` : ""}</div>}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                      <div>
                        <h3 className="font-medium">Connected Edges ({nd.incomingEdges.length} in / {nd.outgoingEdges.length} out)</h3>
                        <ul className="mt-1 space-y-1 text-[12px]">
                          {[...nd.incomingEdges, ...nd.outgoingEdges].map((e) => (
                            <li key={e.id} className="rounded border border-line/60 px-2 py-1">
                              <button type="button" className="text-brand underline" onClick={() => { setSelectedNodeId(null); setSelectedEdgeId(e.id); }}>
                                {e.relationshipType} ({e.evidenceCertainty})
                              </button>
                              <div className="text-muted">{e.explanation}</div>
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  )}
                </QueryState>
              </Drawer>

              <Drawer open={!!selectedEdgeId} onClose={() => setSelectedEdgeId(null)} title={edgeDetailQ.data?.edge?.relationshipType ?? "Edge Evidence"}>
                <QueryState q={edgeDetailQ}>
                  {(ed) => (
                    <div className="space-y-3 text-[13px]">
                      <dl className="grid grid-cols-[130px_1fr] gap-2">
                        <dt className="text-muted">Source</dt><dd>{ed.sourceNode?.label ?? ed.edge.source}</dd>
                        <dt className="text-muted">Target</dt><dd>{ed.targetNode?.label ?? ed.edge.target}</dd>
                        <dt className="text-muted">Relationship</dt><dd className="mono">{ed.edge.relationshipType}</dd>
                        <dt className="text-muted">Traversable</dt><dd>{ed.edge.traversable ? "Yes (structural step)" : "No (context link)"}</dd>
                        <dt className="text-muted">Certainty</dt><dd>{ed.edge.evidenceCertainty}</dd>
                        <dt className="text-muted">Derivation</dt><dd className="mono">{ed.edge.derivationMethod} ({ed.edge.algorithmVersion})</dd>
                        <dt className="text-muted">Evidence Ref</dt><dd className="mono break-all">{ed.edge.evidenceReference ?? "—"}</dd>
                      </dl>
                      <div className="rounded border border-line bg-elevated p-2.5 text-[12px]">
                        {ed.edge.explanation}
                      </div>
                      <div>
                        <h3 className="font-medium">Evidence Records ({ed.evidence.length})</h3>
                        <ul className="mt-1 space-y-1">
                          {ed.evidence.map((ev) => (
                            <li key={ev.id} className="rounded border border-line p-2 text-[12px]">
                              <div className="font-medium">{ev.evidenceKind} · {ev.certainty}</div>
                              <div className="text-muted">{ev.summary}</div>
                              {ev.sourceFile && <div className="mono text-[11px] text-muted">{ev.sourceFile}{ev.lineStart ? `:${ev.lineStart}` : ""}</div>}
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  )}
                </QueryState>
              </Drawer>
            </div>
          );
        }}
      </QueryState>
    </>
  );
}
