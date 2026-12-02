import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/services/adapters";
import { useAuth, useProject } from "@/app/providers";
import { useFindings } from "@/hooks/useApi";
import { TabPanel, ResponsiveData, DemoBanner, Drawer, EmptyState, PageHeader, QueryState, SearchInput, SelectField, SeverityBadge, StatusBadge, Tabs, type Column } from "@/components/ui";
import type { Finding } from "@/types";
import { isDemoMode, modeText } from "@/lib/demo/mode";

const DETAIL_TABS = ["Overview", "Evidence", "Context", "Remediation", "Relationships", "History"];
export function FindingDetail({ f }: { f: Finding }) {
  const [tab, setTab] = useState("Overview"); const { can } = useAuth(); const qc = useQueryClient();
  const upd = useMutation({ mutationFn: (status: Finding["status"]) => api.findings.update(f.id, { status }), onSuccess: () => qc.invalidateQueries({ queryKey: ["findings"] }) });
  const [plan, setPlan] = useState(false);
  return (
    <div className="space-y-3">
      <DemoBanner>Mock finding — example data, not a real detection.</DemoBanner>
      <div className="flex flex-wrap items-center gap-2"><SeverityBadge severity={f.severity} /><StatusBadge status={f.status} /><span className="mono text-muted">{f.cve ?? f.policyId ?? f.id}</span></div>
      <Tabs tabs={DETAIL_TABS} value={tab} onChange={setTab} /><TabPanel tabs={DETAIL_TABS} value={tab} className="space-y-3">
      {tab === "Overview" && <dl className="grid grid-cols-[120px_1fr] gap-2 text-[13px]"><dt className="text-muted">Source</dt><dd>{f.source} {isDemoMode() && <span className="text-[11px] text-info">(mock)</span>}</dd><dt className="text-muted">Description</dt><dd>{f.description ?? f.title}</dd><dt className="text-muted">Package</dt><dd className="mono">{f.packageName ?? "—"} {f.installedVersion}</dd><dt className="text-muted">Fixed in</dt><dd className="mono">{f.fixedVersion ?? "—"}</dd><dt className="text-muted">Resource</dt><dd className="mono">{f.resource ?? "—"}</dd><dt className="text-muted">Path / line</dt><dd className="mono">{f.filePath ?? "—"}{f.lineStart ? `:${f.lineStart}` : ""}</dd></dl>}
      {tab === "Evidence" && <pre className="mono whitespace-pre-wrap rounded-lg bg-elevated p-3">{f.evidence ?? "No evidence available."}</pre>}
      {tab === "Context" && <div className="space-y-3">{f.contextScore !== undefined && <div><div className="flex justify-between text-[12px]"><span>Contextual score{isDemoMode() ? " (illustrative — frontend demo only)" : ""}</span><span className="mono">{f.contextScore}</span></div><div className="h-2 rounded bg-elevated"><div className="h-2 rounded bg-brand" style={{ width: `${f.contextScore}%` }} /></div></div>}<ul className="list-disc pl-5">{(f.factors ?? ["No contextual factors available"]).map((x) => <li key={x}>{x}</li>)}</ul></div>}
      {tab === "Remediation" && <p>{f.fixAvailable ? `Fix available${f.fixedVersion ? `: upgrade to ${f.fixedVersion}` : ""}. Verify by re-running a scan once a backend is connected.` : "No fix available. Consider mitigation or risk acceptance."}</p>}
      {tab === "Relationships" && <div className="space-y-1">{(f.relatedNodes ?? []).map((n) => <div key={n} className="mono">{n}</div>)}<Link className="btn mt-2" to="/app/graph">View in Graph</Link></div>}
      {tab === "History" && <p className="text-muted">First seen {f.firstSeen} · last seen {f.lastSeen}</p>}
      </TabPanel>
      <div className="flex flex-wrap gap-2 border-t border-line pt-3">
        <button className="btn btn-primary" disabled={!can("remediation:create") || plan} onClick={() => setPlan(true)}>{plan ? modeText("Added to plan (demo)", "Added to plan") : "Add to Remediation Plan"}</button>
        <button className="btn" disabled={!can("finding:manage")} onClick={() => upd.mutate("ACCEPTED")}>Mark Accepted</button>
        <button className="btn" disabled={!can("finding:manage")} onClick={() => upd.mutate("FALSE_POSITIVE")}>Mark False Positive</button>
      </div>
      {!can("finding:manage") && <p className="text-[12px] text-muted">Your role cannot change finding status.</p>}
    </div>
  );
}

export function FindingsPage() {
  const q = useFindings(); const { projectId } = useProject(); const { projectId: routeProject } = useParams();
  const [search, setSearch] = useState(""); const [sev, setSev] = useState("All"); const [type, setType] = useState("All"); const [fix, setFix] = useState("All"); const [status, setStatus] = useState("All"); const [all, setAll] = useState(!routeProject);
  const [sel, setSel] = useState<Finding>();
  const cols: Column<Finding>[] = [
    { key: "id", header: "ID", sort: (f) => f.id, render: (f) => <span className="mono">{f.id}</span> },
    { key: "sev", header: "Severity", sort: (f) => ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"].indexOf(f.severity), render: (f) => <SeverityBadge severity={f.severity} /> },
    { key: "t", header: "Title", render: (f) => f.title }, { key: "ty", header: "Type", render: (f) => f.type.toLowerCase() },
    { key: "r", header: "Resource", render: (f) => <span className="mono">{f.resource ?? "—"}</span> }, { key: "p", header: "Package", render: (f) => <span className="mono">{f.packageName ?? "—"}</span> },
    { key: "l", header: "Location", render: (f) => <span className="mono">{f.filePath ?? "—"}{f.lineStart ? `:${f.lineStart}` : ""}</span> },
    { key: "c", header: "Context", sort: (f) => f.contextScore ?? 0, render: (f) => f.contextScore ?? "—" }, { key: "fx", header: "Fix", render: (f) => (f.fixAvailable ? "Yes" : "No") },
    { key: "s", header: "Status", render: (f) => <StatusBadge status={f.status} /> }, { key: "ls", header: "Last seen", render: (f) => f.lastSeen },
  ];
  return (
    <>
      <PageHeader title="Findings" subtitle={modeText("Example findings from mock data", "Findings across your projects")} />
      <DemoBanner>MOCK DATA — these are example findings, not results from analyzing your files.</DemoBanner>
      <div className="glass sticky top-0 z-20 mb-3 flex flex-wrap items-end gap-2 rounded-xl p-3"><SearchInput label="Search findings" value={search} onChange={setSearch} />
        <div className="w-32"><SelectField id="sev" label="Severity" value={sev} onChange={setSev} options={["All", "CRITICAL", "HIGH", "MEDIUM", "LOW"]} /></div>
        <div className="w-40"><SelectField id="type" label="Type" value={type} onChange={setType} options={["All", "VULNERABILITY", "MISCONFIGURATION", "SECRET", "LICENSE", "POLICY"]} /></div>
        <div className="w-32"><SelectField id="fix" label="Fix" value={fix} onChange={setFix} options={["All", "Available", "None"]} /></div>
        <div className="w-36"><SelectField id="st" label="Status" value={status} onChange={setStatus} options={["All", "OPEN", "ACCEPTED", "RESOLVED", "FALSE_POSITIVE"]} /></div>
        <label className="flex items-center gap-2 pb-2 text-[13px]"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />All projects</label></div>
      <QueryState q={q}>{(data) => {
        const rows = data.filter((f) => (all || f.projectId === projectId) && (sev === "All" || f.severity === sev) && (type === "All" || f.type === type) && (fix === "All" || (fix === "Available") === !!f.fixAvailable) && (status === "All" || f.status === status) && (f.title + f.id + (f.packageName ?? "") + (f.cve ?? "")).toLowerCase().includes(search.toLowerCase()));
        return rows.length ? <ResponsiveData caption="Findings" rows={rows} columns={cols} rowKey={(f) => f.id} onRowClick={setSel} cardTitle={(f) => <span>{f.title}</span>} cardMeta={["id", "sev", "r", "c", "fx", "s"]} /> : <EmptyState title="No findings match these filters" />;
      }}</QueryState>
      <Drawer open={!!sel} onClose={() => setSel(undefined)} title={sel?.title ?? ""}>{sel && <FindingDetail f={sel} />}</Drawer>
    </>
  );
}
export function FindingDetailPage() {
  const { findingId = "" } = useParams(); const nav = useNavigate();
  const q = useQuery({ queryKey: ["finding", findingId], queryFn: () => api.findings.get(findingId) });
  return <><PageHeader title="Finding" actions={<button className="btn" onClick={() => nav(-1)}>Back</button>} /><QueryState q={q} empty={<EmptyState title="Finding not found" />}>{(f) => <div className="card max-w-2xl p-4"><h2 className="mb-2 text-[18px] font-semibold">{f.title}</h2><FindingDetail f={f} /></div>}</QueryState></>;
}
