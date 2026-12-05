import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, FileCode2, Play, RefreshCw, ShieldAlert, Sparkles } from "lucide-react";
import { useAuth, useProject } from "@/app/providers";
import { Card, CheckboxField, Drawer, MetricCard, PageHeader, QueryState, SearchInput, Tabs, TabPanel, cx } from "@/components/ui";
import { api } from "@/services/adapters";
import type { RemediationPlan, RemediationRecommendationSummary, RemediationSimulationResult } from "@/types";

const VIEW_TABS = ["Recommendations", "What-If Simulator", "Remediation Plans", "History"];

function applicabilityClass(st: string): string {
  switch (st) {
    case "APPLICABLE": return "border-success/40 bg-success/10 text-success";
    case "CONDITIONALLY_APPLICABLE": return "border-info/40 bg-info/10 text-info";
    case "MANUAL_REVIEW_REQUIRED":
    case "FIX_NOT_AVAILABLE": return "border-warning/40 bg-warning/10 text-warning";
    default: return "border-line bg-elevated text-muted";
  }
}

export function BackendRemediationView() {
  const { projectId } = useProject();
  const { can } = useAuth();
  const qc = useQueryClient();
  const canModify = can("scan:start") || can("project:create") || can("remediation:create");

  const [tab, setTab] = useState("Recommendations");
  const [search, setSearch] = useState("");
  const [catFilter, setCatFilter] = useState("ALL");
  const [effortFilter, setEffortFilter] = useState("ALL");
  const [appFilter, setAppFilter] = useState("ALL");
  const [fixOnly, setFixOnly] = useState(false);
  const [manualOnly, setManualOnly] = useState(false);

  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [detailId, setDetailId] = useState<string | null>(null);
  const [activeSimulation, setActiveSimulation] = useState<RemediationSimulationResult | null>(null);
  const [compareSimId, setCompareSimId] = useState<string>("");
  const [newPlanTitle, setNewPlanTitle] = useState("Security Improvement Plan");

  const recsQ = useQuery({
    queryKey: ["remediation-recommendations", projectId],
    queryFn: () => api.remediation.recommendations!(projectId),
    enabled: !!projectId && !!api.remediation.recommendations,
  });

  const analyticsQ = useQuery({
    queryKey: ["remediation-analytics", projectId],
    queryFn: () => api.remediation.analytics!(projectId),
    enabled: !!projectId && !!api.remediation.analytics,
  });

  const simsQ = useQuery({
    queryKey: ["remediation-simulations", projectId],
    queryFn: () => api.remediation.simulations!(projectId),
    enabled: !!projectId && !!api.remediation.simulations,
  });

  const plansQ = useQuery({
    queryKey: ["remediation-plans", projectId],
    queryFn: () => api.remediation.plans!(projectId),
    enabled: !!projectId && !!api.remediation.plans,
  });

  const historyQ = useQuery({
    queryKey: ["remediation-history", projectId],
    queryFn: () => api.remediation.history!(projectId),
    enabled: !!projectId && !!api.remediation.history,
  });

  const detailQ = useQuery({
    queryKey: ["remediation-detail", detailId],
    queryFn: () => api.remediation.detail!(detailId!),
    enabled: !!detailId && !!api.remediation.detail,
  });

  const generateM = useMutation({
    mutationFn: () => api.remediation.generate!(projectId),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["remediation-recommendations", projectId] });
      qc.invalidateQueries({ queryKey: ["remediation-analytics", projectId] });
    },
  });

  const simulateM = useMutation({
    mutationFn: () => api.remediation.simulate!(projectId, {
      name: `What-If (${selectedIds.length} action${selectedIds.length === 1 ? "" : "s"})`,
      recommendationIds: selectedIds,
    }),
    onSuccess: (res) => {
      setActiveSimulation(res);
      setTab("What-If Simulator");
      qc.invalidateQueries({ queryKey: ["remediation-simulations", projectId] });
      qc.invalidateQueries({ queryKey: ["remediation-analytics", projectId] });
    },
  });

  const optimizeM = useMutation({
    mutationFn: () => api.remediation.optimize!(projectId, { maxActions: 5, maxEffortPoints: 12 }),
    onSuccess: (opt) => {
      setSelectedIds(opt.selectedSteps.map((s) => s.recommendationId));
      setActiveSimulation(opt.combinedSimulation);
      setTab("What-If Simulator");
    },
  });

  const createPlanM = useMutation({
    mutationFn: () => api.remediation.createPlan!(projectId, {
      title: newPlanTitle.trim() || "Remediation Plan",
      sourceSimulationId: activeSimulation?.id,
      recommendationIds: selectedIds,
    }),
    onSuccess: () => {
      setTab("Remediation Plans");
      qc.invalidateQueries({ queryKey: ["remediation-plans", projectId] });
      qc.invalidateQueries({ queryKey: ["remediation-recommendations", projectId] });
      qc.invalidateQueries({ queryKey: ["remediation-analytics", projectId] });
      qc.invalidateQueries({ queryKey: ["remediation-history", projectId] });
    },
  });

  const updateItemM = useMutation({
    mutationFn: ({ planId, itemId, status }: { planId: string; itemId: string; status: string }) =>
      api.remediation.updatePlanItem!(planId, itemId, { status }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["remediation-plans", projectId] });
      qc.invalidateQueries({ queryKey: ["remediation-history", projectId] });
      qc.invalidateQueries({ queryKey: ["remediation-analytics", projectId] });
    },
  });

  const verifyPlanM = useMutation({
    mutationFn: (planId: string) => api.remediation.verifyPlan!(planId),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["remediation-plans", projectId] });
      qc.invalidateQueries({ queryKey: ["remediation-history", projectId] });
      qc.invalidateQueries({ queryKey: ["remediation-analytics", projectId] });
    },
  });

  const filteredRecs = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (recsQ.data ?? []).filter((r: RemediationRecommendationSummary) => {
      if (q && !r.title.toLowerCase().includes(q) && !(r.cveId ?? "").toLowerCase().includes(q) && !(r.componentName ?? "").toLowerCase().includes(q)) return false;
      if (catFilter !== "ALL" && r.findingCategory !== catFilter) return false;
      if (effortFilter !== "ALL" && r.effort !== effortFilter) return false;
      if (appFilter !== "ALL" && r.applicabilityStatus !== appFilter) return false;
      if (fixOnly && !r.fixAvailable) return false;
      if (manualOnly && !r.manualReviewRequired) return false;
      return true;
    });
  }, [recsQ.data, search, catFilter, effortFilter, appFilter, fixOnly, manualOnly]);

  const displayedSim = activeSimulation ?? simsQ.data?.[0] ?? null;
  const compareSim = useMemo(
    () => (simsQ.data ?? []).find((s) => s.id === compareSimId) ?? null,
    [simsQ.data, compareSimId],
  );

  const toggleSelect = (id: string, checked: boolean) => {
    setSelectedIds((prev) => (checked ? Array.from(new Set([...prev, id])) : prev.filter((x) => x !== id)));
  };

  if (!projectId) {
    return (
      <>
        <PageHeader title="Remediation & What-If Simulator" subtitle="Select or create a project to view recommendations, simulations, and verification plans" />
        <Card><p className="text-[13px] text-muted">Choose a project from the selector above to load its PostgreSQL remediation analysis.</p></Card>
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Remediation & What-If Simulator"
        subtitle="Evidence-backed corrective actions, isolated DCRS & graph simulations, bounded planning, and rescan verification"
        actions={
          <div className="flex flex-wrap gap-2">
            {canModify && (
              <>
                <button type="button" className="btn" disabled={generateM.isPending} onClick={() => generateM.mutate()}>
                  <RefreshCw size={15} className={cx("mr-1 inline", generateM.isPending && "animate-spin")} />
                  {generateM.isPending ? "Generating…" : "Refresh Recommendations"}
                </button>
                <button type="button" className="btn" disabled={optimizeM.isPending || (recsQ.data?.length ?? 0) === 0} onClick={() => optimizeM.mutate()}>
                  <Sparkles size={15} className="mr-1 inline" />
                  {optimizeM.isPending ? "Optimizing…" : "Auto-Optimize Bundle"}
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={simulateM.isPending || selectedIds.length === 0}
                  onClick={() => simulateM.mutate()}
                >
                  <Play size={15} className="mr-1 inline" />
                  Simulate Selected ({selectedIds.length})
                </button>
              </>
            )}
          </div>
        }
      />

      {(simulateM.error || optimizeM.error || createPlanM.error || verifyPlanM.error) && (
        <div role="alert" className="mb-3 rounded-lg border border-danger/40 bg-danger/10 p-3 text-[13px] text-danger">
          {((simulateM.error || optimizeM.error || createPlanM.error || verifyPlanM.error) as Error).message}
        </div>
      )}

      {analyticsQ.data && (
        <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-6">
          <MetricCard label="Actionable Items" value={analyticsQ.data.totalActionableRecommendations} hint={`${analyticsQ.data.knownFixCount} simulation-ready`} />
          <MetricCard label="Manual / Unpatched" value={analyticsQ.data.manualReviewCount} />
          <MetricCard label="Open Plans" value={analyticsQ.data.openPlanCount} hint={`${analyticsQ.data.plannedActionsCount} active tasks`} />
          <MetricCard label="Verified Fixed" value={analyticsQ.data.verifiedCorrectiveActionsCount} tone="text-success" />
          <MetricCard
            label="Projected ΔRisk (Hypothetical)"
            value={analyticsQ.data.latestProjectedRiskReduction !== undefined ? `-${Number(analyticsQ.data.latestProjectedRiskReduction).toFixed(2)}` : "—"}
            hint="Non-binding what-if estimate"
          />
          <MetricCard
            label="Verified ΔRisk (Rescan)"
            value={analyticsQ.data.latestVerifiedRiskReduction !== undefined ? `-${Number(analyticsQ.data.latestVerifiedRiskReduction).toFixed(2)}` : "—"}
            tone="text-brand"
            hint={analyticsQ.data.remainingContextualRisk !== undefined ? `Current Index ${analyticsQ.data.remainingContextualRisk}` : "Run rescan to verify"}
          />
        </div>
      )}

      <Tabs tabs={VIEW_TABS} value={tab} onChange={setTab} />
      <TabPanel tabs={VIEW_TABS} value={tab} className="mt-3 space-y-3">
        {tab === "Recommendations" && (
          <QueryState q={recsQ}>
            {(recs) => {
              if (recs.length === 0) {
                return (
                  <Card>
                    <div className="space-y-2">
                      <div className="flex items-center gap-2">
                        <ShieldAlert size={18} className="text-brand" />
                        <h2 className="font-medium">No remediation recommendations generated yet</h2>
                      </div>
                      <p className="text-[13px] text-muted">Complete a security scan or click Refresh Recommendations to evaluate actionable findings for this project.</p>
                    </div>
                  </Card>
                );
              }
              return (
                <>
                  <Card>
                    <div className="flex flex-wrap items-center gap-2">
                      <SearchInput label="Search recommendations" value={search} onChange={setSearch} />
                      <select aria-label="Category filter" value={catFilter} onChange={(e) => setCatFilter(e.target.value)} className="rounded border border-line bg-surface px-2 py-1 text-[12px] text-ink">
                        <option value="ALL">All Categories</option>
                        <option value="VULNERABILITY">Vulnerability</option>
                        <option value="MISCONFIGURATION">Configuration</option>
                        <option value="SECRET">Secret</option>
                      </select>
                      <select aria-label="Effort filter" value={effortFilter} onChange={(e) => setEffortFilter(e.target.value)} className="rounded border border-line bg-surface px-2 py-1 text-[12px] text-ink">
                        <option value="ALL">All Efforts</option>
                        <option value="LOW">Low Effort</option>
                        <option value="MEDIUM">Medium Effort</option>
                        <option value="HIGH">High Effort</option>
                      </select>
                      <select aria-label="Applicability filter" value={appFilter} onChange={(e) => setAppFilter(e.target.value)} className="rounded border border-line bg-surface px-2 py-1 text-[12px] text-ink">
                        <option value="ALL">All Applicabilities</option>
                        <option value="APPLICABLE">Applicable</option>
                        <option value="CONDITIONALLY_APPLICABLE">Conditionally Applicable</option>
                        <option value="MANUAL_REVIEW_REQUIRED">Manual Review</option>
                        <option value="FIX_NOT_AVAILABLE">Fix Not Available</option>
                        <option value="INSUFFICIENT_CONTEXT">Insufficient Context</option>
                      </select>
                      <CheckboxField label="Known fixes only" checked={fixOnly} onChange={setFixOnly} />
                      <CheckboxField label="Manual review only" checked={manualOnly} onChange={setManualOnly} />
                    </div>
                  </Card>

                  <div className="space-y-2">
                    {filteredRecs.map((r) => (
                      <Card key={r.id}>
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div className="space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="mono rounded bg-elevated px-1.5 py-0.5 text-[11px] font-semibold">#{r.priorityRank}</span>
                              <span className={cx("rounded-full border px-2 py-0.5 text-[10px] font-medium", applicabilityClass(r.applicabilityStatus))}>
                                {r.applicabilityStatus}
                              </span>
                              {r.kevListed && <span className="rounded border border-danger/50 bg-danger/10 px-1.5 py-0.5 text-[10px] font-semibold text-danger">CISA KEV</span>}
                              {r.diffAvailable && <span className="rounded border border-info/40 bg-info/10 px-1.5 py-0.5 text-[10px] text-info">Diff Preview</span>}
                              <span className="mono text-[11px] text-muted">{r.actionType} · Effort {r.effort}</span>
                            </div>
                            <h3 className="font-medium text-ink">{r.title}</h3>
                            <p className="text-[12px] text-muted">{r.correctiveAction}</p>
                            <div className="flex flex-wrap gap-3 text-[11px] text-muted">
                              {r.cveId && <span className="mono">{r.cveId}</span>}
                              {r.componentName && (
                                <span className="mono">
                                  {r.componentName}@{r.installedVersion ?? "?"} {r.fixedVersion ? `→ ${r.fixedVersion}` : "(FIX_NOT_AVAILABLE)"}
                                </span>
                              )}
                              {r.affectedFile && <span className="mono">{r.affectedFile}{r.affectedLine ? `:${r.affectedLine}` : ""}</span>}
                              <span>Status: <strong>{r.status}</strong></span>
                            </div>
                          </div>
                          <div className="flex flex-col items-end gap-2">
                            <CheckboxField
                              label="Select for What-If"
                              checked={selectedIds.includes(r.id)}
                              onChange={(chk) => toggleSelect(r.id, chk)}
                            />
                            <button type="button" className="btn h-7 text-[12px]" onClick={() => setDetailId(r.id)}>
                              <FileCode2 size={14} className="mr-1 inline" /> Inspect Evidence &amp; Diff
                            </button>
                          </div>
                        </div>
                      </Card>
                    ))}
                  </div>
                </>
              );
            }}
          </QueryState>
        )}

        {tab === "What-If Simulator" && (
          <div className="space-y-3">
            <Card>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div role="note" className="rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-[12px] text-warning">
                  <strong>Hypothetical What-If Simulation:</strong> Recalculates DCRS v1.0 and Phase 6 paths strictly in memory. Original scan findings, risk runs, and graph snapshots remain immutable until verified by a subsequent real scan.
                </div>
                <div className="flex flex-wrap gap-2">
                  <button type="button" className="btn" onClick={() => { setSelectedIds([]); setActiveSimulation(null); setCompareSimId(""); }}>
                    Reset Selection
                  </button>
                  {canModify && displayedSim && selectedIds.length > 0 && (
                    <div className="flex items-center gap-2">
                      <input
                        aria-label="New remediation plan title"
                        className="input h-8 text-[12px]"
                        value={newPlanTitle}
                        onChange={(e) => setNewPlanTitle(e.target.value)}
                      />
                      <button type="button" className="btn btn-primary h-8 text-[12px]" disabled={createPlanM.isPending} onClick={() => createPlanM.mutate()}>
                        Save as Remediation Plan
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </Card>

            {optimizeM.data && (
              <Card>
                <h3 className="font-medium">Bounded Greedy Optimizer Summary ({optimizeM.data.algorithmName})</h3>
                <p className="mt-1 text-[12px] text-muted">{optimizeM.data.limitationsNote}</p>
                <div className="mt-2 grid grid-cols-2 gap-2 text-[12px] sm:grid-cols-4">
                  <div className="rounded border border-line p-2"><div className="text-muted">Simulations Run</div><div className="mono">{optimizeM.data.simulationsExecuted} / {optimizeM.data.maxSimulationsAllowed}</div></div>
                  <div className="rounded border border-line p-2"><div className="text-muted">Effort Budget Used</div><div className="mono">{optimizeM.data.totalEffortPoints} pts</div></div>
                  <div className="rounded border border-line p-2"><div className="text-muted">Marginal Steps</div><div className="mono">{optimizeM.data.selectedSteps.length}</div></div>
                  <div className="rounded border border-line p-2"><div className="text-muted">Duration</div><div className="mono">{optimizeM.data.durationMs} ms{optimizeM.data.truncated ? " (capped)" : ""}</div></div>
                </div>
              </Card>
            )}

            {displayedSim ? (
              <div className="space-y-3">
                <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
                  <MetricCard label="Baseline Risk Index" value={displayedSim.baselineRiskIndex ?? "Unavailable"} />
                  <MetricCard label="Projected Risk Index" value={displayedSim.projectedRiskIndex ?? "Unavailable"} tone="text-success" hint="Hypothetical" />
                  <MetricCard label="Projected ΔRisk" value={displayedSim.deltaRisk !== undefined ? `${displayedSim.deltaRisk} (${displayedSim.relativeReductionPercent ?? 0}%)` : "Unavailable"} />
                  <MetricCard
                    label="Conservative Bounds [ΔL, ΔU]"
                    value={displayedSim.lowerReduction !== undefined ? `[${displayedSim.lowerReduction}, ${displayedSim.upperReduction}]` : "Unavailable"}
                    hint={`Coverage ${displayedSim.baselineEvidenceCoverage}% → ${displayedSim.projectedEvidenceCoverage}%`}
                  />
                  <MetricCard
                    label="Potential Graph Paths"
                    value={`${displayedSim.baselinePathCount} → ${displayedSim.projectedPathCount}`}
                    hint={displayedSim.graphScopeCompatible ? "Compatible scope" : "Limited graph scope"}
                  />
                </div>

                {displayedSim.conflictsDetected.length > 0 && (
                  <Card>
                    <h3 className="font-medium text-warning">Detected Action Conflicts / Duplicates</h3>
                    <ul className="mt-1 list-disc pl-5 text-[12px] text-muted">
                      {displayedSim.conflictsDetected.map((c, idx) => <li key={idx}>{c}</li>)}
                    </ul>
                  </Card>
                )}

                <Card>
                  <h3 className="font-medium">Simulation Explanation, Assumptions &amp; Limitations</h3>
                  <p className="mt-1 text-[13px] text-ink">{displayedSim.explanation}</p>
                  <div className="mt-2 grid gap-3 md:grid-cols-2 text-[12px]">
                    <div>
                      <div className="font-medium text-muted">Assumptions</div>
                      <ul className="mt-1 list-disc pl-4 text-muted">
                        {displayedSim.assumptions.map((a, i) => <li key={i}>{a}</li>)}
                      </ul>
                    </div>
                    <div>
                      <div className="font-medium text-muted">Limitations</div>
                      <ul className="mt-1 list-disc pl-4 text-muted">
                        {displayedSim.limitations.map((l, i) => <li key={i}>{l}</li>)}
                      </ul>
                    </div>
                  </div>
                </Card>

                {(simsQ.data?.length ?? 0) >= 2 && (
                  <Card>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="font-medium">Compare With Saved Simulation</h3>
                      <select
                        aria-label="Compare simulation"
                        value={compareSimId}
                        onChange={(e) => setCompareSimId(e.target.value)}
                        className="rounded border border-line bg-surface px-2 py-1 text-[12px] text-ink"
                      >
                        <option value="">Select saved simulation…</option>
                        {(simsQ.data ?? []).filter((s) => s.id !== displayedSim.id).map((s) => (
                          <option key={s.id} value={s.id}>{s.name} (Projected {s.projectedRiskIndex}, Δ{s.deltaRisk})</option>
                        ))}
                      </select>
                    </div>
                    {compareSim && (
                      <div className="mt-2 grid grid-cols-3 gap-2 text-[12px]">
                        <div className="rounded border border-line p-2"><div className="text-muted">Active Scenario</div><div className="mono">{displayedSim.name}: Projected {displayedSim.projectedRiskIndex}</div></div>
                        <div className="rounded border border-line p-2"><div className="text-muted">Comparison Scenario</div><div className="mono">{compareSim.name}: Projected {compareSim.projectedRiskIndex}</div></div>
                        <div className="rounded border border-line p-2"><div className="text-muted">Projected Index Spread</div><div className="mono">{Number((displayedSim.projectedRiskIndex ?? 0) - (compareSim.projectedRiskIndex ?? 0)).toFixed(2)}</div></div>
                      </div>
                    )}
                  </Card>
                )}
              </div>
            ) : (
              <Card><p className="text-[13px] text-muted">Select recommendations in the first tab and click Simulate Selected, or click Auto-Optimize Bundle.</p></Card>
            )}
          </div>
        )}

        {tab === "Remediation Plans" && (
          <QueryState q={plansQ}>
            {(plans: RemediationPlan[]) => (
              <div className="space-y-3">
                {plans.length === 0 ? (
                  <Card><p className="text-[13px] text-muted">No remediation plans created yet. Run a simulation or select actions to create an auditable plan.</p></Card>
                ) : (
                  plans.map((pl) => (
                    <Card key={pl.id}>
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div>
                          <div className="flex items-center gap-2">
                            <h3 className="font-medium text-ink">{pl.title}</h3>
                            <span className="rounded border border-line bg-elevated px-2 py-0.5 text-[11px]">{pl.status}</span>
                          </div>
                          <div className="mt-1 text-[11px] text-muted">
                            Created {pl.createdAt.slice(0, 19).replace("T", " ")} · Baseline Scan {pl.baselineScanId?.slice(0, 8) ?? "—"}
                          </div>
                        </div>
                        {canModify && (
                          <button
                            type="button"
                            className="btn btn-primary h-8 text-[12px]"
                            disabled={verifyPlanM.isPending}
                            onClick={() => verifyPlanM.mutate(pl.id)}
                          >
                            <CheckCircle2 size={14} className="mr-1 inline" />
                            {verifyPlanM.isPending ? "Verifying…" : "Verify Against Latest Rescan"}
                          </button>
                        )}
                      </div>

                      <div className="mt-3 space-y-2">
                        {pl.items.map((it) => (
                          <div key={it.id} className="flex flex-wrap items-center justify-between gap-2 rounded border border-line p-2 text-[12px]">
                            <div>
                              <span className="mono mr-2 text-muted">#{it.displayOrder}</span>
                              <span className="font-medium">{it.title}</span>
                              <span className="ml-2 text-muted">({it.actionType} · {it.effort})</span>
                            </div>
                            <div className="flex items-center gap-2">
                              <span className="mono rounded bg-elevated px-2 py-0.5 text-[11px]">{it.status}</span>
                              {canModify && (
                                <select
                                  aria-label={`Status for ${it.title}`}
                                  value={it.status}
                                  onChange={(e) => updateItemM.mutate({ planId: pl.id, itemId: it.id, status: e.target.value })}
                                  className="rounded border border-line bg-surface px-1.5 py-0.5 text-[11px] text-ink"
                                >
                                  {["PROPOSED", "PLANNED", "IN_PROGRESS", "READY_FOR_VERIFICATION", "DEFERRED", "REJECTED"].map((st) => (
                                    <option key={st} value={st}>{st}</option>
                                  ))}
                                </select>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>

                      {pl.verifications.length > 0 && (
                        <div className="mt-3 space-y-2 border-t border-line pt-2">
                          <div className="text-[12px] font-medium">Verification Runs ({pl.verifications.length})</div>
                          {pl.verifications.map((vr) => (
                            <div key={vr.id} className="rounded border border-brand/40 bg-brand/5 p-2.5 text-[12px]">
                              <div className="flex flex-wrap justify-between gap-2 font-medium">
                                <span>Outcome: {vr.overallOutcome}</span>
                                <span className="mono">
                                  Verified ΔRisk: {vr.verifiedDeltaRisk ?? "—"} (Simulated Projected ΔRisk: {vr.projectedDeltaRisk ?? "—"})
                                </span>
                              </div>
                              <p className="mt-1 text-muted">{vr.summary}</p>
                              <ul className="mt-1 space-y-1 text-[11px]">
                                {vr.itemOutcomes.map((io) => (
                                  <li key={io.recommendationId} className="rounded border border-line/60 px-2 py-1">
                                    <strong>{io.outcome}</strong> — {io.title}: {io.reason}
                                  </li>
                                ))}
                              </ul>
                            </div>
                          ))}
                        </div>
                      )}
                    </Card>
                  ))
                )}
              </div>
            )}
          </QueryState>
        )}

        {tab === "History" && (
          <QueryState q={historyQ}>
            {(hist) => (
              <Card>
                {hist.length === 0 ? (
                  <p className="text-[13px] text-muted">No remediation workflow transitions recorded yet.</p>
                ) : (
                  <ul className="space-y-1.5 text-[12px]">
                    {hist.map((h) => (
                      <li key={h.id} className="flex flex-wrap justify-between gap-2 rounded border border-line px-2.5 py-1.5">
                        <span><strong>{h.toStatus}</strong> {h.fromStatus ? `(from ${h.fromStatus})` : ""} — {h.note}</span>
                        <span className="mono text-muted">{h.changedByEmail} · {h.changedAt.slice(0, 19).replace("T", " ")}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </Card>
            )}
          </QueryState>
        )}
      </TabPanel>

      <Drawer open={!!detailId} onClose={() => setDetailId(null)} title={detailQ.data?.recommendation?.title ?? "Recommendation Evidence & Diff"}>
        <QueryState q={detailQ}>
          {(det) => (
            <div className="space-y-3 text-[13px]">
              <dl className="grid grid-cols-[140px_1fr] gap-1.5">
                <dt className="text-muted">Rule / Algorithm</dt><dd className="mono">{det.recommendation.ruleCode} ({det.recommendation.algorithmVersion})</dd>
                <dt className="text-muted">Applicability</dt><dd className="mono">{det.recommendation.applicabilityStatus}</dd>
                <dt className="text-muted">Action Type</dt><dd className="mono">{det.recommendation.actionType}</dd>
                <dt className="text-muted">Affected File</dt><dd className="mono">{det.recommendation.affectedFile ?? "—"}</dd>
                <dt className="text-muted">Fix Source</dt><dd>{det.recommendation.fixSource ?? "—"}</dd>
                {det.recommendation.dependencyPath && (
                  <>
                    <dt className="text-muted">Dependency Path</dt><dd className="mono text-[11px]">{det.recommendation.dependencyPath}</dd>
                  </>
                )}
              </dl>

              <div className="rounded border border-line bg-elevated p-2.5 text-[12px]">
                <div className="font-medium">Priority Rationale</div>
                <p className="mt-1 text-muted">{det.recommendation.priorityRationale}</p>
                <div className="mt-2 font-medium">Compatibility &amp; Operational Impact</div>
                <p className="mt-1 text-muted">{det.compatibilityNotes} {det.operationalImpact}</p>
                <div className="mt-2 font-medium">Limitations</div>
                <p className="mt-1 text-muted">{det.recommendation.limitations}</p>
              </div>

              {det.diffPreview && (
                <div>
                  <div className="mb-1 flex items-center justify-between">
                    <span className="font-medium">Read-Only Configuration Diff Preview</span>
                    <button
                      type="button"
                      className="btn h-7 text-[11px]"
                      onClick={() => {
                        const blob = new Blob([det.diffPreview!], { type: "text/plain" });
                        const url = URL.createObjectURL(blob);
                        const a = document.createElement("a");
                        a.href = url;
                        a.download = `remediation-${det.recommendation.id}.patch`;
                        a.click();
                        URL.revokeObjectURL(url);
                      }}
                    >
                      Download Redacted Patch
                    </button>
                  </div>
                  <pre className="mono overflow-x-auto rounded border border-line bg-elevated p-2.5 text-[11px]">{det.diffPreview}</pre>
                </div>
              )}

              <div>
                <div className="mb-1 font-medium">Supporting Evidence ({det.evidence.length})</div>
                <ul className="space-y-1 text-[12px]">
                  {det.evidence.map((ev) => (
                    <li key={ev.id} className="rounded border border-line p-2">
                      <div className="font-medium">{ev.evidenceKind} · {ev.certainty}</div>
                      <div className="text-muted">{ev.summary}</div>
                    </li>
                  ))}
                </ul>
              </div>

              {det.dependencies.length > 0 && (
                <div>
                  <div className="mb-1 font-medium">Dependencies &amp; Conflicts ({det.dependencies.length})</div>
                  <ul className="space-y-1 text-[12px]">
                    {det.dependencies.map((d, idx) => (
                      <li key={idx} className="rounded border border-line p-2">
                        <strong>{d.relationType}</strong> → {d.targetTitle}: <span className="text-muted">{d.reason}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="flex flex-wrap gap-2">
                <Link className="btn" to="/app/findings">Inspect Finding</Link>
                <Link className="btn" to="/app/risk">Contextual Risk</Link>
              </div>
            </div>
          )}
        </QueryState>
      </Drawer>
    </>
  );
}
