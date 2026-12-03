import { useState } from "react";
import { useParams } from "react-router-dom";
import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import { api } from "@/services/adapters";
import { useProject } from "@/app/providers";
import { useProjectQuery, useScans } from "@/hooks/useApi";
import { Card, DemoBanner, EmptyState, GateBadge, MetricCard, PageHeader, QueryState, RiskScore, SelectField, SeverityBadge, StatusBadge } from "@/components/ui";
import { isDemoMode } from "@/lib/demo/mode";
import type { VersionEntry } from "@/types";

export function HistoryPage() {
  const demo = isDemoMode();
  const { projectId: routePid } = useParams();
  const { projectId: ctxPid } = useProject();
  const projectId = routePid ?? ctxPid;

  const q = useProjectQuery("history", demo) as unknown as UseQueryResult<VersionEntry[]>;
  const scansQ = useScans();
  const [a, setA] = useState("v1.1");
  const [b, setB] = useState("v1.2");

  const projectScans = (scansQ.data ?? []).filter((s) => s.projectId === projectId);
  const [baselineId, setBaselineId] = useState("");
  const [targetId, setTargetId] = useState("");
  const resolvedTarget = targetId || projectScans[0]?.id || "";
  const resolvedBaseline = baselineId || projectScans[1]?.id || "";

  const cmpQ = useQuery({
    queryKey: ["scan-compare", projectId, resolvedBaseline, resolvedTarget],
    queryFn: () =>
      api.scans.compare
        ? api.scans.compare(projectId, resolvedBaseline, resolvedTarget)
        : Promise.reject(new Error("Scan comparison not implemented")),
    enabled: !demo && !!projectId && !!resolvedBaseline && !!resolvedTarget && resolvedBaseline !== resolvedTarget,
  });

  if (demo) {
    return (
      <>
        <PageHeader title="Version history" />
        <DemoBanner>MOCK DATA — example version timeline.</DemoBanner>
        <QueryState q={q} isEmpty={(h) => !h.length}>
          {(h) => {
            const va = h.find((x) => x.version === a);
            const vb = h.find((x) => x.version === b);
            return (
              <div className="space-y-4">
                <ol className="space-y-2 border-l border-line pl-4">
                  {h.map((v) => (
                    <li key={v.version}>
                      <div className="flex flex-wrap items-center gap-3">
                        <b>{v.version}</b>
                        <span className="text-muted">{v.scanDate}</span>
                        Risk <RiskScore value={v.riskScore} />
                        <span>Critical {v.critical}</span>
                        <GateBadge result={v.gate} />
                      </div>
                    </li>
                  ))}
                </ol>
                <Card>
                  <h2 className="mb-2 font-medium">Compare versions</h2>
                  <div className="mb-3 flex gap-2">
                    <div className="w-32"><SelectField id="ca" label="From" value={a} onChange={setA} options={h.map((x) => x.version)} /></div>
                    <div className="w-32"><SelectField id="cb" label="To" value={b} onChange={setB} options={h.map((x) => x.version)} /></div>
                  </div>
                  {va && vb && (
                    <dl className="grid gap-2 text-[13px] sm:grid-cols-2">
                      <div><dt className="text-muted">Risk score change</dt><dd className="mono">{va.riskScore} → {vb.riskScore} ({vb.riskScore - va.riskScore >= 0 ? "+" : ""}{vb.riskScore - va.riskScore})</dd></div>
                      <div><dt className="text-muted">Gate</dt><dd>{va.gate} → {vb.gate}</dd></div>
                      <div><dt className="text-muted">New findings</dt><dd className="mono">{vb.newFindings.join(", ") || "none"}</dd></div>
                      <div><dt className="text-muted">Resolved findings</dt><dd className="mono">{vb.resolved.join(", ") || "none"}</dd></div>
                      <div className="sm:col-span-2"><dt className="text-muted">Policy regressions</dt><dd>{vb.regressions.join("; ") || "none"}</dd></div>
                    </dl>
                  )}
                </Card>
              </div>
            );
          }}
        </QueryState>
      </>
    );
  }

  return (
    <>
      <PageHeader title="Scan History & Comparison" subtitle="Deterministic cross-scan diff for findings and SBOM components" />
      <QueryState
        q={scansQ}
        isEmpty={() => !projectScans.length}
        empty={<EmptyState title="No scans recorded yet" hint="Run at least two scans on a project to compare findings and SBOM components across revisions." />}
      >
        {() => (
          <div className="space-y-4">
            <Card>
              <h2 className="mb-2 font-medium">Project Scan Timeline</h2>
              <ol className="space-y-2 border-l border-line pl-4 text-[13px]">
                {projectScans.map((s) => (
                  <li key={s.id} className="flex flex-wrap items-center gap-3">
                    <span className="mono font-medium">{s.id.slice(0, 8)}</span>
                    <StatusBadge status={s.status} />
                    <span className="text-muted">{s.startedAt.slice(0, 19).replace("T", " ")}</span>
                    <span>Findings: <strong>{s.findings}</strong></span>
                    <span className="mono text-[12px] text-muted">{s.scannerVersion ?? ""}</span>
                  </li>
                ))}
              </ol>
            </Card>

            <Card className="space-y-4">
              <h2 className="font-medium">Compare Scans</h2>
              {projectScans.length < 2 ? (
                <p className="text-[13px] text-muted">At least 2 scans are required for deterministic comparison.</p>
              ) : (
                <>
                  <div className="flex flex-wrap gap-3">
                    <div className="min-w-[240px]">
                      <label htmlFor="cmp-base" className="text-[12px] text-muted">Baseline scan</label>
                      <select id="cmp-base" className="input mt-1" value={resolvedBaseline} onChange={(e) => setBaselineId(e.target.value)}>
                        {projectScans.map((s) => (
                          <option key={s.id} value={s.id}>{s.id.slice(0, 8)} · {s.status} · {s.startedAt.slice(0, 16)}</option>
                        ))}
                      </select>
                    </div>
                    <div className="min-w-[240px]">
                      <label htmlFor="cmp-tgt" className="text-[12px] text-muted">Target scan</label>
                      <select id="cmp-tgt" className="input mt-1" value={resolvedTarget} onChange={(e) => setTargetId(e.target.value)}>
                        {projectScans.map((s) => (
                          <option key={s.id} value={s.id}>{s.id.slice(0, 8)} · {s.status} · {s.startedAt.slice(0, 16)}</option>
                        ))}
                      </select>
                    </div>
                  </div>
                  {resolvedBaseline === resolvedTarget && (
                    <p className="text-[13px] text-warning">Select two distinct scans to compare.</p>
                  )}
                  {cmpQ.isLoading && <p className="text-[13px] text-muted">Computing deterministic finding &amp; component diff…</p>}
                  {cmpQ.isError && <p role="alert" className="text-[13px] text-danger">{(cmpQ.error as Error).message}</p>}
                  {cmpQ.data && (
                    <div className="space-y-4">
                      {cmpQ.data.comparisonIncomplete && (
                        <div role="alert" className="rounded-xl border border-warning/40 bg-warning/10 p-3 text-[13px] text-warning">
                          <strong>Comparison marked incomplete:</strong> {(cmpQ.data.limitations ?? []).join(" ") || "One or both scans did not complete cleanly or changed scanner scope."}
                        </div>
                      )}
                      {!cmpQ.data.comparisonIncomplete && cmpQ.data.limitations && cmpQ.data.limitations.length > 0 && (
                        <div role="note" className="rounded-xl border border-info/40 bg-info/10 p-3 text-[12px] text-info">
                          {cmpQ.data.limitations.join(" ")}
                        </div>
                      )}
                      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
                        <MetricCard label="Newly detected" value={cmpQ.data.newFindingsCount} tone="text-sev-high" />
                        <MetricCard label="No longer detected" value={cmpQ.data.noLongerDetectedCount} tone="text-success" />
                        <MetricCard label="Persistent findings" value={cmpQ.data.persistentFindingsCount} />
                        <MetricCard label="Component changes" value={cmpQ.data.addedComponentsCount + cmpQ.data.removedComponentsCount + cmpQ.data.updatedComponentsCount} />
                      </div>
                      <div className="grid gap-3 md:grid-cols-2">
                        <div className="rounded-xl border border-line p-3">
                          <h3 className="mb-2 text-[13px] font-medium">Newly Detected ({cmpQ.data.newlyDetected.length})</h3>
                          {cmpQ.data.newlyDetected.length === 0 ? <p className="text-[12px] text-muted">None</p> : (
                            <ul className="space-y-1.5 text-[12px]">
                              {cmpQ.data.newlyDetected.map((f) => (
                                <li key={f.comparisonKey} className="flex items-center justify-between gap-2">
                                  <span>{f.title}</span>
                                  <SeverityBadge severity={(f.severity as "HIGH") ?? "UNKNOWN"} />
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                        <div className="rounded-xl border border-line p-3">
                          <h3 className="mb-2 text-[13px] font-medium">No Longer Detected ({cmpQ.data.noLongerDetected.length})</h3>
                          <p className="mb-2 text-[11px] text-muted">Absent in target scan; may indicate patch remediation, source removal, or scope change.</p>
                          {cmpQ.data.noLongerDetected.length === 0 ? <p className="text-[12px] text-muted">None</p> : (
                            <ul className="space-y-1.5 text-[12px]">
                              {cmpQ.data.noLongerDetected.map((f) => (
                                <li key={f.comparisonKey} className="flex items-center justify-between gap-2">
                                  <span>{f.title}</span>
                                  <span className="mono text-muted">{f.packageName ?? f.cve ?? f.ruleId ?? ""}</span>
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                      </div>
                      <div className="grid gap-3 md:grid-cols-3 text-[12px]">
                        <div className="rounded-xl border border-line p-3">
                          <div className="mb-1 font-medium">Added Components ({cmpQ.data.addedComponents.length})</div>
                          <ul className="mono space-y-1 text-muted">{cmpQ.data.addedComponents.slice(0, 15).map((c, idx) => <li key={idx}>{c.name}@{c.version}</li>)}</ul>
                        </div>
                        <div className="rounded-xl border border-line p-3">
                          <div className="mb-1 font-medium">Removed Components ({cmpQ.data.removedComponents.length})</div>
                          <ul className="mono space-y-1 text-muted">{cmpQ.data.removedComponents.slice(0, 15).map((c, idx) => <li key={idx}>{c.name}@{c.version}</li>)}</ul>
                        </div>
                        <div className="rounded-xl border border-line p-3">
                          <div className="mb-1 font-medium">Updated Components ({cmpQ.data.updatedComponents.length})</div>
                          <ul className="mono space-y-1 text-muted">{cmpQ.data.updatedComponents.slice(0, 15).map((c, idx) => <li key={idx}>{c.name}: {c.baselineVersion} → {c.targetVersion}</li>)}</ul>
                        </div>
                      </div>
                    </div>
                  )}
                </>
              )}
            </Card>
          </div>
        )}
      </QueryState>
    </>
  );
}
