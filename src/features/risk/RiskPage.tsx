import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { UseQueryResult } from "@tanstack/react-query";
import { api } from "@/services/adapters";
import { useAuth, useProject } from "@/app/providers";
import { useProjectQuery } from "@/hooks/useApi";
import {
  Card,
  DemoBanner,
  DemoTag,
  Drawer,
  PageHeader,
  QueryState,
  ResponsiveData,
  SelectField,
  SeverityBadge,
} from "@/components/ui";
import type {
  AssetContext,
  FindingRiskAssessment,
  PrioritizedFindingRisk,
  RiskClassification,
  RiskEvidenceState,
  RiskFactors,
} from "@/types";
import { isDemoMode } from "@/lib/demo/mode";

const DEMO_FACTORS: [keyof RiskFactors, string][] = [
  ["exposure", "Exposure contribution"],
  ["privilege", "Privilege contribution"],
  ["sensitivity", "Sensitivity contribution"],
  ["environment", "Environment contribution"],
  ["fixAvailability", "Fix availability"],
  ["policyImportance", "Policy contribution"],
];

const DemoBar = ({ label, v }: { label: string; v: number }) => (
  <div>
    <div className="flex justify-between text-[12px]">
      <span>{label}</span>
      <span className="mono">{v}</span>
    </div>
    <div className="h-1.5 rounded bg-elevated" role="img" aria-label={`${label}: ${v} of 100`}>
      <div className="h-1.5 rounded bg-info transition-[width] duration-300" style={{ width: `${v}%` }} />
    </div>
  </div>
);

function classBadgeTone(c: RiskClassification): string {
  switch (c) {
    case "CRITICAL":
      return "border-sev-critical/50 bg-sev-critical/15 text-sev-critical";
    case "HIGH":
      return "border-sev-high/50 bg-sev-high/15 text-sev-high";
    case "MEDIUM":
      return "border-sev-medium/50 bg-sev-medium/15 text-sev-medium";
    case "LOW":
      return "border-sev-low/50 bg-sev-low/15 text-sev-low";
    case "MINIMAL":
      return "border-success/50 bg-success/15 text-success";
    case "INSUFFICIENT_CONTEXT":
    default:
      return "border-warning/50 bg-warning/15 text-warning";
  }
}

function stateBadgeTone(s: RiskEvidenceState): string {
  switch (s) {
    case "KNOWN":
      return "border-success/40 bg-success/10 text-success";
    case "STALE":
      return "border-warning/40 bg-warning/10 text-warning";
    case "CONFLICTING":
      return "border-sev-high/40 bg-sev-high/10 text-sev-high";
    case "NOT_APPLICABLE":
      return "border-line bg-elevated text-muted";
    case "UNKNOWN":
    default:
      return "border-danger/40 bg-danger/10 text-danger";
  }
}

function DemoRiskView() {
  const q = useProjectQuery("risk") as unknown as UseQueryResult<RiskFactors[]>;
  return (
    <>
      <PageHeader title="Contextual risk" subtitle="How context changes base severity" actions={<DemoTag />} />
      <DemoBanner>Illustrative frontend score — frontend demo only. This is not an AI model and not a measured result.</DemoBanner>
      <QueryState q={q} isEmpty={(i) => !i.length}>
        {(items) => (
          <div className="grid gap-3 lg:grid-cols-2">
            {items.map((r) => {
              const delta = r.contextualRisk - r.baseRisk;
              return (
                <Card key={r.findingId}>
                  <h2 className="font-medium">{r.title}</h2>
                  <div className="mono text-muted">{r.findingId}</div>
                  <div className="my-3 flex flex-wrap gap-6">
                    <div>
                      <div className="text-[12px] text-muted">Base risk</div>
                      <div className="text-[28px] font-semibold">{r.baseRisk}</div>
                    </div>
                    <div>
                      <div className="text-[12px] text-muted">Contextual risk</div>
                      <div className="text-[28px] font-semibold text-sev-high">{r.contextualRisk}</div>
                    </div>
                    <div>
                      <div className="text-[12px] text-muted">Risk delta</div>
                      <div className={`text-[28px] font-semibold ${delta >= 0 ? "text-sev-critical" : "text-success"}`}>
                        {delta >= 0 ? "▲ +" : "▼ "}
                        {delta}
                      </div>
                    </div>
                  </div>
                  <div className="space-y-2">
                    {DEMO_FACTORS.map(([k, l]) => (
                      <DemoBar key={k} label={l} v={r[k] as number} />
                    ))}
                  </div>
                  <p className="mt-3 text-[13px] text-muted">{r.explanation}</p>
                  <p className="mt-1 text-[11px] text-info">
                    Final contextual score: {r.contextualRisk} — illustrative frontend score.
                  </p>
                </Card>
              );
            })}
          </div>
        )}
      </QueryState>
    </>
  );
}

export function RiskPage() {
  if (isDemoMode()) {
    return <DemoRiskView />;
  }
  return <BackendRiskView />;
}

function BackendRiskView() {
  const { projectId } = useProject();
  const { can } = useAuth();
  const qc = useQueryClient();

  const [classification, setClassification] = useState("ALL");
  const [category, setCategory] = useState("ALL");
  const [kevOnly, setKevOnly] = useState(false);
  const [unknownOnly, setUnknownOnly] = useState(false);
  const [sortBy, setSortBy] = useState("score");
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [editingAssetCtx, setEditingAssetCtx] = useState(false);
  const [actionMsg, setActionMsg] = useState<string>();
  const [actionErr, setActionErr] = useState<string>();

  const [envTier, setEnvTier] = useState("UNKNOWN");
  const [bizCrit, setBizCrit] = useState("UNKNOWN");
  const [dataSens, setDataSens] = useState("UNKNOWN");
  const [svcTier, setSvcTier] = useState("UNKNOWN");
  const [justification, setJustification] = useState("");

  const summaryQ = useQuery({
    queryKey: ["risk-summary", projectId],
    queryFn: () => (api.risk.summary ? api.risk.summary(projectId) : Promise.reject(new Error("Risk summary unavailable"))),
    enabled: Boolean(projectId),
    retry: 0,
  });

  const prioritizedQ = useQuery({
    queryKey: ["risk-prioritized", projectId, classification, category, kevOnly, unknownOnly, sortBy],
    queryFn: () =>
      api.risk.prioritized
        ? api.risk.prioritized(projectId, {
            classification,
            category,
            kevOnly,
            unknownContextOnly: unknownOnly,
            sortBy,
            page: 0,
            size: 100,
          })
        : Promise.resolve([]),
    enabled: Boolean(projectId),
    retry: 0,
  });

  const assetCtxQ = useQuery({
    queryKey: ["asset-context", projectId],
    queryFn: () => (api.risk.assetContext ? api.risk.assetContext(projectId) : Promise.reject(new Error("Asset context unavailable"))),
    enabled: Boolean(projectId),
    retry: 0,
  });

  const assetHistQ = useQuery({
    queryKey: ["asset-context-history", projectId],
    queryFn: () => (api.risk.assetContextHistory ? api.risk.assetContextHistory(projectId) : Promise.resolve([])),
    enabled: Boolean(projectId) && editingAssetCtx,
    retry: 0,
  });

  const runsQ = useQuery({
    queryKey: ["risk-runs", projectId],
    queryFn: () => (api.risk.assessmentRuns ? api.risk.assessmentRuns(projectId) : Promise.resolve([])),
    enabled: Boolean(projectId),
    retry: 0,
  });

  const detailQ = useQuery({
    queryKey: ["finding-risk", selectedFindingId],
    queryFn: () =>
      selectedFindingId && api.findings.risk
        ? api.findings.risk(selectedFindingId)
        : Promise.reject(new Error("Finding risk detail unavailable")),
    enabled: Boolean(selectedFindingId),
    retry: 0,
  });

  const reassessMut = useMutation({
    mutationFn: () => (api.risk.reassess ? api.risk.reassess(projectId) : Promise.reject(new Error("Reassess unavailable"))),
    onSuccess: (res) => {
      setActionErr(undefined);
      setActionMsg(`Reassessed scan with ${res.profileKey} v${res.profileVersionLabel} — Project Risk Index ${res.projectRiskIndex}.`);
      qc.invalidateQueries({ queryKey: ["risk-summary", projectId] });
      qc.invalidateQueries({ queryKey: ["risk-prioritized", projectId] });
      qc.invalidateQueries({ queryKey: ["risk-runs", projectId] });
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.invalidateQueries({ queryKey: ["projects"] });
    },
    onError: (e) => setActionErr((e as Error).message),
  });

  const saveAssetCtxMut = useMutation({
    mutationFn: async (andReassess: boolean) => {
      if (!api.risk.updateAssetContext) throw new Error("Asset context update unavailable");
      const saved = await api.risk.updateAssetContext(projectId, {
        environmentTier: envTier,
        businessCriticality: bizCrit,
        dataSensitivity: dataSens,
        serviceImportance: svcTier,
        justification: justification.trim() || undefined,
      });
      if (andReassess && api.risk.reassess) {
        await api.risk.reassess(projectId);
      }
      return { saved, reassessed: andReassess };
    },
    onSuccess: ({ reassessed }) => {
      setActionErr(undefined);
      setEditingAssetCtx(false);
      setActionMsg(reassessed ? "Asset context updated and contextual risk reassessed." : "Authorized asset context saved.");
      qc.invalidateQueries({ queryKey: ["asset-context", projectId] });
      qc.invalidateQueries({ queryKey: ["asset-context-history", projectId] });
      if (reassessed) {
        qc.invalidateQueries({ queryKey: ["risk-summary", projectId] });
        qc.invalidateQueries({ queryKey: ["risk-prioritized", projectId] });
        qc.invalidateQueries({ queryKey: ["risk-runs", projectId] });
        qc.invalidateQueries({ queryKey: ["findings"] });
        qc.invalidateQueries({ queryKey: ["projects"] });
      }
    },
    onError: (e) => setActionErr((e as Error).message),
  });

  const beginEditAssetCtx = (ctx?: AssetContext) => {
    setEnvTier(ctx?.environmentTier ?? "UNKNOWN");
    setBizCrit(ctx?.businessCriticality ?? "UNKNOWN");
    setDataSens(ctx?.dataSensitivity ?? "UNKNOWN");
    setSvcTier(ctx?.serviceImportance ?? "UNKNOWN");
    setJustification(ctx?.justification ?? "");
    setEditingAssetCtx((prev) => !prev);
  };

  const canModify = can("scan:start") || can("project:create");

  return (
    <div className="space-y-4">
      <PageHeader
        title="Contextual Risk Intelligence"
        subtitle="Deterministic DCRS prioritization, uncertainty intervals, and explainable factor evidence"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center rounded-md border border-info/40 bg-info/10 px-2 py-1 text-[12px] text-info">DCRS v1.0 · Non-probabilistic score</span>
            {canModify && (
              <button
                type="button"
                className="btn-primary"
                disabled={reassessMut.isPending}
                onClick={() => reassessMut.mutate()}
              >
                {reassessMut.isPending ? "Reassessing…" : "Reassess Risk"}
              </button>
            )}
          </div>
        }
      />

      {actionMsg && (
        <div role="status" className="rounded-lg border border-success/40 bg-success/10 px-3 py-2 text-[13px] text-success">
          {actionMsg}
        </div>
      )}
      {actionErr && (
        <div role="alert" className="rounded-lg border border-danger/40 bg-danger/10 px-3 py-2 text-[13px] text-danger">
          {actionErr}
        </div>
      )}

      <QueryState q={summaryQ}>
        {(s) => (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
            <Card>
              <div className="text-[12px] text-muted">Project Risk Index (Tail-Weighted)</div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="text-[30px] font-semibold">{s.projectRiskIndex}</span>
                <span className="text-[12px] text-muted">/ 100</span>
              </div>
              <div className="mt-2 text-[12px] text-muted">
                Highest finding: <strong className="mono">{s.highestFindingScore}</strong> · Profile:{" "}
                <span className="mono">{s.profileKey} v{s.profileVersionLabel}</span>
              </div>
            </Card>

            <Card>
              <div className="text-[12px] text-muted">Contextual Classification Breakdown</div>
              <div className="mt-2 grid grid-cols-3 gap-1.5 text-[12px]">
                <div className="rounded bg-elevated px-2 py-1">CRIT <strong className="mono text-sev-critical">{s.criticalCount}</strong></div>
                <div className="rounded bg-elevated px-2 py-1">HIGH <strong className="mono text-sev-high">{s.highCount}</strong></div>
                <div className="rounded bg-elevated px-2 py-1">MED <strong className="mono text-sev-medium">{s.mediumCount}</strong></div>
                <div className="rounded bg-elevated px-2 py-1">LOW <strong className="mono text-sev-low">{s.lowCount}</strong></div>
                <div className="rounded bg-elevated px-2 py-1">MIN <strong className="mono text-success">{s.minimalCount}</strong></div>
                <div className="rounded bg-elevated px-2 py-1">INSUF <strong className="mono text-warning">{s.insufficientContextCount}</strong></div>
              </div>
              <div className="mt-2 text-[11px] text-muted">
                Excluded: {s.acceptedExcludedCount} accepted, {s.falsePositiveExcludedCount} FP · {s.duplicateGroupCount} dup groups
              </div>
            </Card>

            <Card>
              <div className="text-[12px] text-muted">Evidence Coverage &amp; Active KEV</div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="text-[30px] font-semibold">{s.averageEvidenceCoverage}%</span>
                <span className="text-[12px] text-muted">mean factor coverage</span>
              </div>
              <div className="mt-2 text-[12px] text-muted">
                CISA KEV findings: <strong className="mono text-sev-critical">{s.kevListedCount}</strong>
              </div>
              {s.assessedAt && (
                <div className="mt-1 text-[11px] text-muted">Assessed: {s.assessedAt.slice(0, 19).replace("T", " ")}</div>
              )}
            </Card>

            <Card>
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-[12px] text-muted">Authorized Asset Context</div>
                  <div className="mt-1 text-[13px] font-medium">
                    {assetCtxQ.data?.configured ? (
                      <span className="mono">
                        {assetCtxQ.data.environmentTier} · {assetCtxQ.data.businessCriticality}
                      </span>
                    ) : (
                      <span className="text-warning">Unconfigured (UNKNOWN)</span>
                    )}
                  </div>
                </div>
                {canModify && (
                  <button type="button" className="btn px-2 py-1 text-[12px]" onClick={() => beginEditAssetCtx(assetCtxQ.data)}>
                    {editingAssetCtx ? "Close" : "Configure"}
                  </button>
                )}
              </div>
              <div className="mt-2 text-[12px] text-muted">
                Data: <strong className="mono">{assetCtxQ.data?.dataSensitivity ?? "UNKNOWN"}</strong> · Tier:{" "}
                <strong className="mono">{assetCtxQ.data?.serviceImportance ?? "UNKNOWN"}</strong>
              </div>
              {assetCtxQ.data?.configuredByEmail && (
                <div className="mt-1 text-[11px] text-muted">Set by {assetCtxQ.data.configuredByEmail}</div>
              )}
            </Card>
          </div>
        )}
      </QueryState>

      {editingAssetCtx && (
        <Card className="space-y-3 border-brand/40">
          <div className="flex items-center justify-between">
            <h2 className="font-medium">Configure Authorized Project Asset Context</h2>
            <span className="text-[11px] text-muted">Changes are audited &amp; recorded in asset_context_history</span>
          </div>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <SelectField
              id="asset-env-tier"
              label="Environment Tier"
              value={envTier}
              onChange={setEnvTier}
              options={["UNKNOWN", "PRODUCTION", "STAGING", "TESTING", "DEVELOPMENT"]}
            />
            <SelectField
              id="asset-biz-crit"
              label="Business Criticality"
              value={bizCrit}
              onChange={setBizCrit}
              options={["UNKNOWN", "CRITICAL", "HIGH", "MEDIUM", "LOW"]}
            />
            <SelectField
              id="asset-data-sens"
              label="Data Sensitivity"
              value={dataSens}
              onChange={setDataSens}
              options={["UNKNOWN", "RESTRICTED", "CONFIDENTIAL", "INTERNAL", "PUBLIC"]}
            />
            <SelectField
              id="asset-svc-tier"
              label="Service Tier"
              value={svcTier}
              onChange={setSvcTier}
              options={["UNKNOWN", "TIER_1", "TIER_2", "TIER_3"]}
            />
          </div>
          <div>
            <label htmlFor="asset-ctx-just" className="mb-1 block text-[12px] text-muted">
              Justification / Owner Approval Note
            </label>
            <input
              id="asset-ctx-just"
              className="input w-full"
              placeholder="e.g., Production internet-facing checkout service processing PCI cardholder tokens"
              value={justification}
              onChange={(e) => setJustification(e.target.value)}
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              className="btn"
              disabled={saveAssetCtxMut.isPending}
              onClick={() => saveAssetCtxMut.mutate(false)}
            >
              Save Asset Context
            </button>
            <button
              type="button"
              className="btn-primary"
              disabled={saveAssetCtxMut.isPending}
              onClick={() => saveAssetCtxMut.mutate(true)}
            >
              Save &amp; Reassess Risk
            </button>
          </div>
          {assetHistQ.data && assetHistQ.data.length > 0 && (
            <div className="pt-2">
              <div className="mb-1 text-[12px] font-medium">Asset Context Change Log</div>
              <ul className="space-y-1 text-[12px]">
                {assetHistQ.data.slice(0, 5).map((h) => (
                  <li key={h.id} className="rounded border border-line bg-elevated/50 px-2 py-1">
                    <span className="mono">{h.changedAt.slice(0, 19).replace("T", " ")}</span> · {h.changedByEmail}
                    {h.justification ? ` · "${h.justification}"` : ""}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </Card>
      )}

      <Card className="space-y-3">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <h2 className="font-medium">Prioritized Findings Explorer</h2>
            <p className="text-[12px] text-muted">
              Findings ordered by DCRS contextual score with [Lower, Upper] uncertainty bands
            </p>
          </div>
          <div className="flex flex-wrap items-end gap-2">
            <div className="w-40">
              <SelectField
                id="risk-class-filter"
                label="Classification"
                value={classification}
                onChange={setClassification}
                options={["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "MINIMAL", "INSUFFICIENT_CONTEXT"]}
              />
            </div>
            <div className="w-40">
              <SelectField
                id="risk-cat-filter"
                label="Category"
                value={category}
                onChange={setCategory}
                options={["ALL", "VULNERABILITY", "MISCONFIGURATION", "SECRET"]}
              />
            </div>
            <div className="w-36">
              <SelectField
                id="risk-sort"
                label="Sort By"
                value={sortBy}
                onChange={setSortBy}
                options={["score", "upperBound", "coverage", "epss"]}
              />
            </div>
            <label className="flex items-center gap-1.5 pb-2 text-[12px]">
              <input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} /> KEV Only
            </label>
            <label className="flex items-center gap-1.5 pb-2 text-[12px]">
              <input type="checkbox" checked={unknownOnly} onChange={(e) => setUnknownOnly(e.target.checked)} /> Incomplete Context
            </label>
          </div>
        </div>

        <QueryState q={prioritizedQ} isEmpty={(rows) => rows.length === 0}>
          {(rows: PrioritizedFindingRisk[]) => (
            <ResponsiveData
              caption="Prioritized findings by contextual risk"
              rows={rows}
              rowKey={(r) => r.findingId}
              cardTitle={(r) => r.title}
              columns={[
                {
                  key: "t",
                  header: "Finding",
                  render: (r) => (
                    <div>
                      <div className="font-medium">{r.title}</div>
                      <div className="mono text-[11px] text-muted">
                        {r.cve ?? r.ruleId ?? r.findingCategory}
                        {r.kevListed && <span className="ml-2 rounded bg-sev-critical/20 px-1.5 py-0.5 text-sev-critical">KEV</span>}
                        {typeof r.epssProbability === "number" && (
                          <span className="ml-2">EPSS {(r.epssProbability * 100).toFixed(1)}%</span>
                        )}
                      </div>
                    </div>
                  ),
                },
                {
                  key: "orig",
                  header: "Scanner",
                  render: (r) => <SeverityBadge severity={r.originalSeverity as "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"} />,
                },
                {
                  key: "dcrs",
                  header: "DCRS Priority",
                  render: (r) => (
                    <div>
                      <span className={`inline-block rounded border px-2 py-0.5 text-[11px] font-medium ${classBadgeTone(r.riskClassification)}`}>
                        {r.riskClassification} {r.contextualRiskScore !== undefined ? `(${r.contextualRiskScore})` : ""}
                      </span>
                      <div className="mono mt-0.5 text-[11px] text-muted">
                        Bounds [{r.lowerBoundScore}, {r.upperBoundScore}]
                      </div>
                    </div>
                  ),
                },
                {
                  key: "cov",
                  header: "Coverage",
                  render: (r) => (
                    <div className="w-28">
                      <div className="mono text-[12px]">{r.evidenceCoveragePercent}%</div>
                      <div className="h-1.5 rounded bg-elevated">
                        <div className="h-1.5 rounded bg-brand" style={{ width: `${Math.min(100, r.evidenceCoveragePercent)}%` }} />
                      </div>
                      {r.missingFactors.length > 0 && (
                        <div className="mt-0.5 text-[10px] text-warning">{r.missingFactors.length} unknown factor(s)</div>
                      )}
                    </div>
                  ),
                },
                {
                  key: "act",
                  header: "Explainability",
                  render: (r) => (
                    <button type="button" className="btn px-2 py-1 text-[12px]" onClick={() => setSelectedFindingId(r.findingId)}>
                      Inspect Breakdown
                    </button>
                  ),
                },
              ]}
            />
          )}
        </QueryState>
      </Card>

      {runsQ.data && runsQ.data.length > 0 && (
        <Card className="space-y-2">
          <h2 className="font-medium">Contextual Evaluation Run History</h2>
          <p className="text-[12px] text-muted">Immutable audit trail preserving prior risk assessments across scans &amp; updates</p>
          <ResponsiveData
            caption="Risk evaluation runs"
            rows={runsQ.data}
            rowKey={(r) => r.id}
            cardTitle={(r) => r.triggerType}
            columns={[
              { key: "dt", header: "Assessed At", render: (r) => <span className="mono text-[12px]">{r.createdAt.slice(0, 19).replace("T", " ")}</span> },
              { key: "tr", header: "Trigger", render: (r) => <span className="mono">{r.triggerType}</span> },
              { key: "pr", header: "Profile", render: (r) => <span className="mono">{r.profileKey} v{r.profileVersionLabel}</span> },
              { key: "idx", header: "Project Index", render: (r) => <strong className="mono">{r.projectRiskIndex ?? "—"}</strong> },
              { key: "cnt", header: "Evaluated", render: (r) => `${r.findingsEvaluated} (${r.insufficientContextCount} insuf.)` },
              { key: "ms", header: "Duration", render: (r) => (r.durationMs !== undefined ? `${r.durationMs} ms` : "—") },
            ]}
          />
        </Card>
      )}

      <Drawer open={Boolean(selectedFindingId)} onClose={() => setSelectedFindingId(null)} title="DCRS Factor Breakdown & Explainability">
        {detailQ.isLoading && <p className="text-muted">Loading factor breakdown…</p>}
        {detailQ.isError && <p role="alert" className="text-danger">{(detailQ.error as Error).message}</p>}
        {detailQ.data && <FindingBreakdownPanel d={detailQ.data} />}
      </Drawer>
    </div>
  );
}

export function FindingBreakdownPanel({ d }: { d: FindingRiskAssessment }) {
  return (
    <div className="space-y-4 text-[13px]">
      <div>
        <div className="font-medium">{d.findingTitle}</div>
        <div className="mono text-[11px] text-muted">
          {d.cve ?? d.ruleId ?? d.findingCategory} · Profile v{d.profileVersionLabel} · {d.algorithmVersion}
        </div>
      </div>

      <div className="grid gap-2 sm:grid-cols-3">
        <div className="rounded-lg border border-line p-2.5">
          <div className="text-[11px] text-muted">DCRS Point Score</div>
          <div className="mt-1 text-[22px] font-semibold">
            {d.contextualRiskScore !== undefined ? d.contextualRiskScore : "INSUFFICIENT"}
          </div>
          <span className={`inline-block rounded border px-1.5 py-0.5 text-[11px] ${classBadgeTone(d.riskClassification)}`}>
            {d.riskClassification}
          </span>
        </div>
        <div className="rounded-lg border border-line p-2.5">
          <div className="text-[11px] text-muted">Uncertainty Interval</div>
          <div className="mono mt-1 text-[16px] font-medium">
            [{d.lowerBoundScore}, {d.upperBoundScore}]
          </div>
          <div className="text-[11px] text-muted">{d.uncertaintyBandSpan ?? "Exact bounds"}</div>
        </div>
        <div className="rounded-lg border border-line p-2.5">
          <div className="text-[11px] text-muted">Evidence Coverage</div>
          <div className="mt-1 text-[22px] font-semibold">{d.evidenceCoveragePercent}%</div>
          <div className="text-[11px] text-muted">Scanner baseline: {d.originalSeverity}</div>
        </div>
      </div>

      <div className="rounded-lg border border-line bg-elevated/40 p-3">
        <div className="mb-1 text-[12px] font-medium">Explainable Justification</div>
        <p className="text-[12px] leading-relaxed">{d.explanation}</p>
      </div>

      <div>
        <div className="mb-2 text-[12px] font-medium">8-Factor Evaluation &amp; Provenance</div>
        <div className="space-y-2">
          {d.factors.map((f) => (
            <div key={f.factorKey} className="rounded-lg border border-line p-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium">{f.factorLabel}</span>
                <div className="flex items-center gap-2">
                  <span className={`rounded border px-1.5 py-0.5 text-[10px] ${stateBadgeTone(f.state)}`}>{f.state}</span>
                  <span className="mono text-[12px]">
                    {f.normalizedValue !== undefined ? `v=${f.normalizedValue.toFixed(2)}` : "v=—"} × w={f.weight.toFixed(2)} ={" "}
                    <strong>{f.weightedContribution.toFixed(3)}</strong>
                  </span>
                </div>
              </div>
              <div className="mt-1 text-[12px] text-muted">{f.reason}</div>
              {(f.evidenceSource || f.evidenceReference) && (
                <div className="mono mt-1 text-[11px] text-muted">
                  Source: {f.evidenceSource ?? "—"} {f.evidenceReference ? `· Ref: ${f.evidenceReference}` : ""}
                </div>
              )}
            </div>
          ))}
        </div>
      </div>

      {d.correlations && d.correlations.length > 0 && (
        <div>
          <div className="mb-1 text-[12px] font-medium">Context Correlation Links</div>
          <ul className="space-y-1 text-[12px]">
            {d.correlations.map((c, idx) => (
              <li key={idx} className="rounded border border-line bg-elevated/40 px-2.5 py-1.5">
                <span className="mono">{c.correlationMethod}</span> · Confidence: <strong>{c.confidence}</strong>
                {c.serviceName ? ` · Service: ${c.serviceName}` : ""}
                <div className="text-[11px] text-muted">{c.rationale}</div>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
