import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/services/adapters";
import { useAuth, useProject } from "@/app/providers";
import { useFindings } from "@/hooks/useApi";
import { TabPanel, ResponsiveData, DemoBanner, Drawer, EmptyState, PageHeader, QueryState, SearchInput, SelectField, SeverityBadge, StatusBadge, Tabs, type Column } from "@/components/ui";
import type { Finding, FindingStatus } from "@/types";
import { isDemoMode, modeText } from "@/lib/demo/mode";
import { FindingBreakdownPanel } from "@/features/risk/RiskPage";

const DETAIL_TABS = ["Overview", "Evidence", "Context", "Remediation", "Relationships", "History", "Intelligence"];
const REVIEW_STATUSES: FindingStatus[] = ["OPEN", "UNDER_REVIEW", "REVIEWED", "ACCEPTED", "RESOLVED", "FALSE_POSITIVE"];

export function FindingDetail({ f }: { f: Finding }) {
  const [tab, setTab] = useState("Overview");
  const { can } = useAuth();
  const qc = useQueryClient();
  const demo = isDemoMode();
  const [reviewStatus, setReviewStatus] = useState<FindingStatus>(f.status);
  const [justification, setJustification] = useState("");
  const [scope, setScope] = useState("project-wide");
  const [expiresAt, setExpiresAt] = useState("");
  const [reviewErr, setReviewErr] = useState<string>();

  const intelQ = useQuery({
    queryKey: ["finding-intel", f.id],
    queryFn: () => (api.findings.intelligence ? api.findings.intelligence(f.id) : Promise.resolve(undefined)),
    enabled: !demo && tab === "Intelligence",
    retry: 0,
  });

  const riskQ = useQuery({
    queryKey: ["finding-risk", f.id],
    queryFn: () => (api.findings.risk ? api.findings.risk(f.id) : Promise.resolve(undefined)),
    enabled: !demo && tab === "Context",
    retry: 0,
  });

  const historyQ = useQuery({
    queryKey: ["finding-history", f.id],
    queryFn: () => (api.findings.history ? api.findings.history(f.id) : Promise.resolve([])),
    enabled: !demo && tab === "History",
    retry: 0,
  });

  const remQ = useQuery({
    queryKey: ["finding-remediations", f.id],
    queryFn: () => (api.remediation?.forFinding ? api.remediation.forFinding(f.id) : Promise.resolve([])),
    enabled: !demo && !!api.remediation?.forFinding,
    retry: 0,
  });

  const upd = useMutation({
    mutationFn: (status: Finding["status"]) => api.findings.update(f.id, { status }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.invalidateQueries({ queryKey: ["finding", f.id] });
    },
  });

  const reviewMut = useMutation({
    mutationFn: () => {
      if ((reviewStatus === "ACCEPTED" || reviewStatus === "FALSE_POSITIVE") && justification.trim().length < 8) {
        throw new Error("Justification must be at least 8 characters when marking ACCEPTED or FALSE_POSITIVE.");
      }
      if (api.findings.review) {
        return api.findings.review(f.id, {
          status: reviewStatus,
          justification: justification.trim() || undefined,
          scope: scope.trim() || undefined,
          expiresAt: expiresAt ? `${expiresAt}T23:59:59Z` : undefined,
        });
      }
      return api.findings.update(f.id, { status: reviewStatus });
    },
    onSuccess: () => {
      setReviewErr(undefined);
      setJustification("");
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.invalidateQueries({ queryKey: ["finding", f.id] });
      qc.invalidateQueries({ queryKey: ["finding-history", f.id] });
    },
    onError: (e) => setReviewErr((e as Error).message),
  });
  const [plan, setPlan] = useState(false);

  return (
    <div className="space-y-3">
      <DemoBanner>Mock finding — example data, not a real detection.</DemoBanner>
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={f.severity} />
        <StatusBadge status={f.status} />
        <span className="mono text-muted">{f.cve ?? f.ruleId ?? f.policyId ?? f.id}</span>
        {f.kevListed && (
          <span className="rounded-md border border-danger/40 bg-danger/10 px-2 py-0.5 text-[11px] font-semibold text-danger">
            CISA KEV
          </span>
        )}
        {typeof f.epssProbability === "number" && (
          <span className="mono rounded-md border border-info/40 bg-info/10 px-2 py-0.5 text-[11px] text-info">
            EPSS {(f.epssProbability * 100).toFixed(1)}%
          </span>
        )}
      </div>
      <Tabs tabs={DETAIL_TABS} value={tab} onChange={setTab} />
      <TabPanel tabs={DETAIL_TABS} value={tab} className="space-y-3">
        {tab === "Overview" && (
          <dl className="grid grid-cols-[120px_1fr] gap-2 text-[13px]">
            <dt className="text-muted">Source</dt>
            <dd>{f.source} {demo && <span className="text-[11px] text-info">(mock)</span>}</dd>
            {f.originalSeverity && (
              <>
                <dt className="text-muted">Original severity</dt>
                <dd className="mono">{f.originalSeverity}</dd>
              </>
            )}
            <dt className="text-muted">Description</dt>
            <dd>{f.description ?? f.title}</dd>
            <dt className="text-muted">Package</dt>
            <dd className="mono">{f.packageName ?? "—"} {f.installedVersion ?? ""}</dd>
            {f.purl && (
              <>
                <dt className="text-muted">PURL</dt>
                <dd className="mono break-all text-[12px]">{f.purl}</dd>
              </>
            )}
            <dt className="text-muted">Fixed in</dt>
            <dd className="mono">{f.fixedVersion ?? (f.fixState ? `Status: ${f.fixState}` : "—")}</dd>
            <dt className="text-muted">Resource</dt>
            <dd className="mono">{f.resource ?? "—"}</dd>
            <dt className="text-muted">Path / line</dt>
            <dd className="mono">{f.filePath ?? "—"}{f.lineStart ? `:${f.lineStart}` : ""}</dd>
            {f.confidenceNote && (
              <>
                <dt className="text-muted">Notes</dt>
                <dd className="text-muted">{f.confidenceNote}</dd>
              </>
            )}
          </dl>
        )}
        {tab === "Evidence" && (
          <pre className="mono whitespace-pre-wrap rounded-lg bg-elevated p-3">
            {f.evidence ?? "No evidence available."}
          </pre>
        )}
        {tab === "Context" && (
          <div className="space-y-3">
            {demo ? (
              <>
                {f.contextScore !== undefined ? (
                  <div>
                    <div className="flex justify-between text-[12px]">
                      <span>Contextual score (illustrative — frontend demo only)</span>
                      <span className="mono">{f.contextScore}</span>
                    </div>
                    <div className="h-2 rounded bg-elevated">
                      <div className="h-2 rounded bg-brand" style={{ width: `${f.contextScore}%` }} />
                    </div>
                  </div>
                ) : (
                  <p className="text-[13px] text-muted">
                    No contextual risk factors computed yet for this demo item.
                  </p>
                )}
                <ul className="list-disc pl-5">
                  {(f.factors ?? ["No contextual risk factors computed yet"]).map((x) => <li key={x}>{x}</li>)}
                </ul>
              </>
            ) : riskQ.isLoading ? (
              <p className="text-[13px] text-muted">Loading DCRS contextual risk breakdown…</p>
            ) : riskQ.isError ? (
              <p className="text-[13px] text-muted">
                Contextual risk breakdown is not yet available ({(riskQ.error as Error).message}). Re-run or reassess the project scan to compute DCRS v1.0 evidence.
              </p>
            ) : riskQ.data ? (
              <FindingBreakdownPanel d={riskQ.data} />
            ) : (
              <p className="text-[13px] text-muted">No contextual risk assessment recorded yet for this finding.</p>
            )}
          </div>
        )}
        {tab === "Remediation" && (
          <div className="space-y-2 text-[13px]">
            <p>
              {f.remediation
                ? f.remediation
                : f.fixAvailable
                  ? `Fix available${f.fixedVersion ? `: upgrade to ${f.fixedVersion}` : ""}. Verify by re-running a scan.`
                  : "No upstream fix version reported. Consider compensating controls or risk acceptance."}
            </p>
            {f.referenceUrls && f.referenceUrls.length > 0 && (
              <ul className="list-disc pl-5 text-[12px]">
                {f.referenceUrls.map((u) => (
                  <li key={u}>
                    <a className="text-brand underline break-all" href={u} target="_blank" rel="noreferrer noopener">{u}</a>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
        {tab === "Relationships" && (
          <div className="space-y-2 text-[13px]">
            {(f.relatedNodes ?? []).map((n) => <div key={n} className="mono">{n}</div>)}
            {demo ? (
              <Link className="btn mt-2" to="/app/graph">View in Graph</Link>
            ) : (
              <>
                <p className="text-muted">Full attack-graph reachability simulation is scoped outside DCRS prioritization. Inspect verified software dependency paths below.</p>
                <Link className="btn" to={`/app/projects/${f.projectId}/dependencies`}>Open Dependency Graph</Link>
              </>
            )}
          </div>
        )}
        {tab === "History" && (
          <div className="space-y-2 text-[13px]">
            <p className="text-muted">First seen {f.firstSeen} · last seen {f.lastSeen}</p>
            {!demo && (
              historyQ.isLoading ? (
                <p className="text-muted">Loading review history…</p>
              ) : historyQ.isError ? (
                <p className="text-danger">{(historyQ.error as Error).message}</p>
              ) : historyQ.data && historyQ.data.length > 0 ? (
                <ul className="space-y-2">
                  {historyQ.data.map((h) => (
                    <li key={h.id} className="rounded-lg border border-line bg-elevated/60 p-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
                        <span><strong className="mono">{h.fromStatus}</strong> → <strong className="mono">{h.toStatus}</strong></span>
                        <span className="text-muted">{h.reviewedAt.slice(0, 19).replace("T", " ")}</span>
                      </div>
                      <div className="mt-1 text-[12px] text-muted">Reviewer: {h.reviewerEmail}{h.scope ? ` · Scope: ${h.scope}` : ""}{h.expiresAt ? ` · Expires: ${h.expiresAt.slice(0, 10)}` : ""}</div>
                      {h.justification && <p className="mt-1 text-[12px]">{h.justification}</p>}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-muted">No status transitions recorded yet for this finding.</p>
              )
            )}
          </div>
        )}
        {tab === "Intelligence" && (
          <div className="space-y-3 text-[13px]">
            {demo ? (
              <p className="text-info">Demo workspace: external vulnerability feeds (NVD, EPSS, CISA KEV, OSV) are not queried in demo mode.</p>
            ) : intelQ.isLoading ? (
              <p className="text-muted">Loading CVE intelligence &amp; provenance…</p>
            ) : intelQ.isError ? (
              <p role="alert" className="text-danger">{(intelQ.error as Error).message}</p>
            ) : intelQ.data ? (
              <div className="space-y-3">
                <div className="grid gap-2 sm:grid-cols-2">
                  <div className="rounded-lg border border-line p-2.5">
                    <div className="text-[11px] text-muted">Severity Comparison</div>
                    <div className="mt-1">Scanner: <strong>{intelQ.data.scannerSeverity ?? "UNKNOWN"}</strong> · External: <strong>{intelQ.data.externalSeverity ?? "Unavailable"}</strong></div>
                    {intelQ.data.advisoryStatus && <div className="mt-1 text-[11px] text-muted">Advisory status: {intelQ.data.advisoryStatus}</div>}
                  </div>
                  <div className="rounded-lg border border-line p-2.5">
                    <div className="text-[11px] text-muted">CVSS Metadata</div>
                    <div className="mono mt-1">
                      {intelQ.data.cvssBaseScore !== undefined
                        ? `CVSS v${intelQ.data.cvssVersion ?? "?"} ${intelQ.data.cvssBaseScore} (${intelQ.data.cvssAuthority ?? "Unknown authority"})`
                        : "CVSS unavailable"}
                    </div>
                    {intelQ.data.cvssVector && <div className="mono mt-1 break-all text-[11px] text-muted">{intelQ.data.cvssVector}</div>}
                  </div>
                  <div className="rounded-lg border border-line p-2.5">
                    <div className="text-[11px] text-muted">EPSS Exploit Prediction (FIRST.org)</div>
                    {typeof intelQ.data.epssProbability === "number" ? (
                      <>
                        <div className="mono mt-1 font-semibold">
                          {(intelQ.data.epssProbability * 100).toFixed(2)}% (percentile {(Number(intelQ.data.epssPercentile ?? 0) * 100).toFixed(1)}%)
                        </div>
                        <p className="mt-1 text-[11px] text-muted">{intelQ.data.epssExplanation ?? "Estimated probability of exploitation activity in the wild over the next 30 days (not a guarantee of exploitability or exposure)."}</p>
                      </>
                    ) : (
                      <p className="mt-1 text-[12px] text-muted">EPSS score unknown / unavailable for this finding.</p>
                    )}
                  </div>
                  <div className="rounded-lg border border-line p-2.5">
                    <div className="text-[11px] text-muted">CISA KEV Catalog Status</div>
                    <div className="mt-1 font-semibold">{intelQ.data.kevStatus}</div>
                    {intelQ.data.kevDetail ? (
                      <div className="mt-1 space-y-0.5 text-[11px] text-muted">
                        <div>{intelQ.data.kevDetail.vendor} {intelQ.data.kevDetail.product} — {intelQ.data.kevDetail.vulnerabilityName}</div>
                        {intelQ.data.kevDetail.requiredAction && <div>Required action: {intelQ.data.kevDetail.requiredAction}</div>}
                        {intelQ.data.kevDetail.catalogDueDate && <div>Catalog due date: {intelQ.data.kevDetail.catalogDueDate} ({intelQ.data.kevDetail.catalogDueDateNote})</div>}
                        {intelQ.data.kevDetail.knownRansomwareUse && <div>Ransomware use: {intelQ.data.kevDetail.knownRansomwareUse}</div>}
                      </div>
                    ) : (
                      <p className="mt-1 text-[11px] text-muted">
                        {intelQ.data.kevStatus === "UNAVAILABLE" ? "KEV feed has not been synced yet." : "Not present in synced CISA KEV catalog (does not guarantee immunity)."}
                      </p>
                    )}
                  </div>
                </div>
                <dl className="grid grid-cols-[120px_1fr] gap-1.5 text-[12px]">
                  <dt className="text-muted">CWEs</dt><dd className="mono">{intelQ.data.cweIds?.join(", ") || "—"}</dd>
                  <dt className="text-muted">Aliases</dt><dd className="mono">{intelQ.data.aliases?.join(", ") || "—"}</dd>
                  <dt className="text-muted">Fix state</dt><dd className="mono">{intelQ.data.fixState ?? "UNKNOWN"}{intelQ.data.fixedVersions?.length ? ` (${intelQ.data.fixedVersions.join(", ")})` : ""}</dd>
                  <dt className="text-muted">Freshness</dt><dd className="mono">{intelQ.data.freshnessStatus}{intelQ.data.retrievedAt ? ` · ${intelQ.data.retrievedAt.slice(0, 19).replace("T", " ")}` : ""}</dd>
                </dl>
                {intelQ.data.providerRecords && intelQ.data.providerRecords.length > 0 && (
                  <div>
                    <div className="mb-1 text-[12px] font-medium">Provider provenance</div>
                    <ul className="space-y-1 text-[11px]">
                      {intelQ.data.providerRecords.map((pr, idx) => (
                        <li key={`${pr.provider}-${idx}`} className="flex flex-wrap justify-between gap-2 rounded border border-line px-2 py-1">
                          <span className="mono font-medium">{pr.provider} ({pr.externalId ?? "—"})</span>
                          <span className="text-muted">{pr.status}{pr.cvssBaseScore !== undefined ? ` · CVSS ${pr.cvssBaseScore}` : ""} · {pr.freshnessStatus ?? "CACHED"}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            ) : (
              <p className="text-muted">No intelligence metadata available.</p>
            )}
          </div>
        )}
      </TabPanel>
      <div className="space-y-2 border-t border-line pt-3">
        {demo ? (
          <div className="flex flex-wrap gap-2">
            <button className="btn btn-primary" disabled={!can("remediation:create") || plan} onClick={() => setPlan(true)}>
              {plan ? "Added to plan (demo)" : "Add to Remediation Plan"}
            </button>
            <button className="btn" disabled={upd.isPending || !can("finding:manage")} onClick={() => upd.mutate("ACCEPTED")}>Mark Accepted</button>
            <button className="btn" disabled={upd.isPending || !can("finding:manage")} onClick={() => upd.mutate("FALSE_POSITIVE")}>Mark False Positive</button>
          </div>
        ) : (
          <div className="space-y-2">
            <div className="text-[12px] font-medium">Governance review</div>
            <div className="grid gap-2 sm:grid-cols-3">
              <div>
                <label htmlFor="rev-status" className="text-[11px] text-muted">Target status</label>
                <select id="rev-status" className="input h-8 text-[12px]" value={reviewStatus} disabled={!can("finding:manage")} onChange={(e) => setReviewStatus(e.target.value as FindingStatus)}>
                  {REVIEW_STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
                </select>
              </div>
              <div>
                <label htmlFor="rev-scope" className="text-[11px] text-muted">Scope</label>
                <input id="rev-scope" className="input h-8 text-[12px]" value={scope} disabled={!can("finding:manage")} onChange={(e) => setScope(e.target.value)} placeholder="e.g. project-wide" />
              </div>
              <div>
                <label htmlFor="rev-exp" className="text-[11px] text-muted">Expires on (optional)</label>
                <input id="rev-exp" type="date" className="input h-8 text-[12px]" value={expiresAt} disabled={!can("finding:manage")} onChange={(e) => setExpiresAt(e.target.value)} />
              </div>
            </div>
            <div>
              <label htmlFor="rev-just" className="text-[11px] text-muted">Justification (required ≥ 8 chars for Accepted / False Positive)</label>
              <textarea id="rev-just" rows={2} className="input text-[12px]" value={justification} disabled={!can("finding:manage")} onChange={(e) => setJustification(e.target.value)} placeholder="Document compensating controls, applicability, or false-positive evidence…" />
            </div>
            <div className="flex flex-wrap gap-2">
              <button type="button" className="btn btn-primary" disabled={reviewMut.isPending || !can("finding:manage")} onClick={() => reviewMut.mutate()}>
                {reviewMut.isPending ? "Saving review…" : "Submit review"}
              </button>
              <Link className="btn" to="/app/remediation">
                Remediation &amp; Simulator{remQ.data?.length ? ` (${remQ.data.length})` : ""}
              </Link>
            </div>
            {remQ.data && remQ.data.length > 0 && (
              <div className="rounded border border-line bg-elevated p-2 text-[12px]">
                <span className="font-medium">Recommended action:</span> {remQ.data[0].title} ({remQ.data[0].applicabilityStatus})
              </div>
            )}
            {reviewErr && <p role="alert" className="text-[12px] text-danger">{reviewErr}</p>}
          </div>
        )}
      </div>
      {upd.isError && <p role="alert" className="text-[12px] text-danger">{(upd.error as Error).message}</p>}
      {!can("finding:manage") && <p className="text-[12px] text-muted">Your role cannot change finding status.</p>}
    </div>
  );
}

export function FindingsPage() {
  const q = useFindings();
  const { projectId } = useProject();
  const { projectId: routeProject } = useParams();
  const [search, setSearch] = useState("");
  const [sev, setSev] = useState("All");
  const [type, setType] = useState("All");
  const [fix, setFix] = useState("All");
  const [status, setStatus] = useState("All");
  const [all, setAll] = useState(!routeProject);
  const [sel, setSel] = useState<Finding>();

  const cols: Column<Finding>[] = [
    { key: "id", header: "ID", sort: (f) => f.id, render: (f) => <span className="mono">{isDemoMode() ? f.id : (f.cve ?? f.ruleId ?? f.id.slice(0, 8))}</span> },
    { key: "sev", header: "Severity", sort: (f) => ["UNKNOWN", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"].indexOf(f.severity), render: (f) => <SeverityBadge severity={f.severity} /> },
    { key: "t", header: "Title", render: (f) => f.title },
    { key: "ty", header: "Type", render: (f) => f.type.toLowerCase() },
    { key: "r", header: "Resource", render: (f) => <span className="mono">{f.resource ?? "—"}</span> },
    { key: "p", header: "Package", render: (f) => <span className="mono">{f.packageName ?? "—"}</span> },
    { key: "l", header: "Location", render: (f) => <span className="mono">{f.filePath ?? "—"}{f.lineStart ? `:${f.lineStart}` : ""}</span> },
    { key: "c", header: isDemoMode() ? "Context" : "EPSS / KEV", sort: (f) => (isDemoMode() ? (f.contextScore ?? 0) : (f.epssProbability ?? -1)), render: (f) => isDemoMode() ? (f.contextScore ?? "—") : (<span className="mono text-[12px]">{typeof f.epssProbability === "number" ? `${(f.epssProbability * 100).toFixed(1)}%` : "—"}{f.kevListed ? " · KEV" : ""}</span>) },
    { key: "fx", header: "Fix", render: (f) => (f.fixAvailable ? "Yes" : "No") },
    { key: "s", header: "Status", render: (f) => <StatusBadge status={f.status} /> },
    { key: "ls", header: "Last seen", render: (f) => f.lastSeen.slice(0, 10) },
  ];

  return (
    <>
      <PageHeader title="Findings" subtitle={modeText("Example findings from mock data", "Normalized security findings across your scanned projects")} />
      <DemoBanner>MOCK DATA — these are example findings, not results from analyzing your files.</DemoBanner>
      <div className="glass sticky top-0 z-20 mb-3 flex flex-wrap items-end gap-2 rounded-xl p-3">
        <SearchInput label="Search findings" value={search} onChange={setSearch} />
        <div className="w-32"><SelectField id="sev" label="Severity" value={sev} onChange={setSev} options={["All", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]} /></div>
        <div className="w-40"><SelectField id="type" label="Type" value={type} onChange={setType} options={["All", "VULNERABILITY", "MISCONFIGURATION", "SECRET", "LICENSE", "POLICY"]} /></div>
        <div className="w-32"><SelectField id="fix" label="Fix" value={fix} onChange={setFix} options={["All", "Available", "None"]} /></div>
        <div className="w-40"><SelectField id="st" label="Status" value={status} onChange={setStatus} options={["All", "OPEN", "UNDER_REVIEW", "REVIEWED", "ACCEPTED", "RESOLVED", "FALSE_POSITIVE"]} /></div>
        <label className="flex items-center gap-2 pb-2 text-[13px]"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />All projects</label>
      </div>
      <QueryState q={q}>
        {(data) => {
          if (!data.length) {
            return <EmptyState title="No findings detected" hint={modeText("No mock findings.", "No findings were detected by completed scans yet, or no scan has run yet.")} />;
          }
          const rows = data.filter((f) =>
            (all || f.projectId === projectId) &&
            (sev === "All" || f.severity === sev) &&
            (type === "All" || f.type === type) &&
            (fix === "All" || (fix === "Available") === !!f.fixAvailable) &&
            (status === "All" || f.status === status) &&
            (f.title + f.id + (f.packageName ?? "") + (f.cve ?? "") + (f.ruleId ?? "") + (f.filePath ?? "")).toLowerCase().includes(search.toLowerCase())
          );
          return rows.length
            ? <ResponsiveData caption="Findings" rows={rows} columns={cols} rowKey={(f) => f.id} onRowClick={setSel} cardTitle={(f) => <span>{f.title}</span>} cardMeta={["id", "sev", "r", "c", "fx", "s"]} />
            : <EmptyState title="No findings match these filters" />;
        }}
      </QueryState>
      <Drawer open={!!sel} onClose={() => setSel(undefined)} title={sel?.title ?? ""}>{sel && <FindingDetail f={sel} />}</Drawer>
    </>
  );
}

export function FindingDetailPage() {
  const { findingId = "" } = useParams();
  const nav = useNavigate();
  const q = useQuery({ queryKey: ["finding", findingId], queryFn: () => api.findings.get(findingId) });
  return (
    <>
      <PageHeader title="Finding" actions={<button className="btn" onClick={() => nav(-1)}>Back</button>} />
      <QueryState q={q} empty={<EmptyState title="Finding not found" />}>
        {(f) => (
          <div className="card max-w-2xl p-4">
            <h2 className="mb-2 text-[18px] font-semibold">{f.title}</h2>
            <FindingDetail f={f} />
          </div>
        )}
      </QueryState>
    </>
  );
}
