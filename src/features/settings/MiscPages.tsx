import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/services/adapters";
import { useAuth, useProject, useTheme } from "@/app/providers";
import { Card, CheckboxField, DataTable, ResponsiveData, TabPanel, DemoBanner, EmptyState, FormField, PageHeader, QueryState, SearchInput, SelectField, SeverityBadge, Tabs } from "@/components/ui";
import { STATUS_LABEL, useBackendStatus } from "@/hooks/useBackendStatus";
import { ROLE_PERMISSIONS } from "@/app/permissions";
import { isDemoMode, modeText } from "@/lib/demo/mode";
import type { Role } from "@/types";
import { RiskProfilesAdminSection } from "@/features/risk/RiskProfilesAdminSection";
import { BackendCicdView } from "@/features/settings/BackendCicdView";

const YAML = `# TEMPLATE ONLY — not an active integration
name: deployshield-gate
on: [push]
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Request policy gate evaluation
        run: |
          curl -X POST "$DEPLOYSHIELD_URL/api/v1/policy-gates/evaluate" \\
            -H "Authorization: Bearer $DEPLOYSHIELD_TOKEN" \\
            -d '{"projectId":"<id>","environment":"Production"}'`;
const CI_STEPS = [["Generate integration token", "Tokens are created by the backend. Not available in demo mode — no token is generated in the frontend."], ["Add DeployShield workflow", "Copy the template below into .github/workflows/."], ["Run scan", "The workflow requests a scan via POST /api/v1/scans."], ["Evaluate gate", "The workflow calls POST /api/v1/policy-gates/evaluate."], ["Allow or block deployment", "The job fails when the gate returns FAIL."]];
export function CicdPage() {
  if (!isDemoMode()) {
    return <BackendCicdView />;
  }
  return <><PageHeader title="CI/CD" subtitle="GitHub Actions integration setup" /><DemoBanner>No integrations are connected. Steps and snippets are templates only.</DemoBanner>
    <ol className="mb-4 grid gap-2 md:grid-cols-5">{CI_STEPS.map(([t, d], i) => <li key={t} className="card p-3"><div className="mb-1 grid h-6 w-6 place-items-center rounded-full border border-brand/40 text-[12px] text-brand">{i + 1}</div><div className="text-[13px] font-medium">{t}</div><div className="mt-1 text-[12px] text-muted">{isDemoMode() ? d : d.replace(" Not available in demo mode — no token is generated in the frontend.", "")}</div></li>)}</ol>
    <div className="grid gap-3 md:grid-cols-3">{["GitHub Actions", "Generic webhook", "API integration"].map((n) => <Card key={n}><h2 className="font-medium">{n}</h2><span className="mt-2 inline-block rounded-md border border-line px-2 py-0.5 text-[12px] text-muted">{modeText("Not Connected", "Not configured")}</span></Card>)}</div>
    <Card className="mt-3"><h2 className="mb-2 font-medium">GitHub Actions template</h2><pre className="glass-strong mono overflow-x-auto rounded-lg p-3">{YAML}</pre></Card></>;
}

export function ReportsPage() {
  const demo = isDemoMode();
  const q = useQuery({ queryKey: ["reports"], queryFn: () => api.reports.list() });
  const complianceQ = useQuery({
    queryKey: ["compliance-controls"],
    queryFn: () => api.reports.complianceControls!(),
    enabled: !demo && !!api.reports.complianceControls,
  });
  const qc = useQueryClient();
  const { can } = useAuth();
  const { projectId } = useProject();
  const [name, setName] = useState("");
  const [format, setFormat] = useState("PDF");
  const [reportType, setReportType] = useState("COMPLIANCE_MAPPING");
  const m = useMutation({
    mutationFn: () => api.reports.create({ name, format: format as "PDF", projectId, reportType }),
    onSuccess: () => { setName(""); qc.invalidateQueries({ queryKey: ["reports"] }); qc.invalidateQueries({ queryKey: ["compliance-controls"] }); },
  });

  const downloadReport = async (id: string) => {
    if (!api.reports.download) return;
    const res = await api.reports.download(id);
    const url = URL.createObjectURL(res.blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = res.filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <>
      <PageHeader title="Reports & Compliance Evidence" subtitle={demo ? undefined : "Generate downloadable PDF, CSV, JSON, and CycloneDX security & compliance bundles"} />
      {demo && <DemoBanner>Generated from mock frontend data.</DemoBanner>}
      {can("report:create") && (
        <form className="card mb-4 flex flex-wrap items-end gap-2 p-3" onSubmit={(e) => { e.preventDefault(); if (name) m.mutate(); }}>
          <FormField id="rn" label="Report name"><input id="rn" className="input" value={name} onChange={(e) => setName(e.target.value)} /></FormField>
          {!demo && <div className="w-48"><SelectField id="rt" label="Report type" value={reportType} onChange={setReportType} options={["COMPLIANCE_MAPPING", "PROJECT_SECURITY", "ARTIFACT_SECURITY", "AUDIT_EVIDENCE", "PORTFOLIO_SUMMARY"]} /></div>}
          <div className="w-36"><SelectField id="rf" label="Format" value={format} onChange={setFormat} options={demo ? ["PDF", "JSON", "CSV"] : ["PDF", "CSV", "JSON", "CYCLONEDX"]} /></div>
          <button className="btn btn-primary" disabled={!name || m.isPending}>{demo ? "Create report configuration" : "Generate Report"}</button>
          {demo && <span className="pb-2 text-[12px] text-muted">Export available after backend integration.</span>}
        </form>
      )}
      <QueryState q={q} isEmpty={(r) => !r.length} empty={<EmptyState title="No reports yet" />}>
        {(r) => (
          <ResponsiveData
            caption="Reports"
            rows={r}
            rowKey={(x) => x.id}
            cardTitle={(x) => x.name}
            columns={[
              { key: "n", header: "Name", render: (x) => <Link className="text-brand" to={`/app/reports/${x.id}`}>{x.name}</Link> },
              { key: "p", header: "Project", render: (x) => x.projectId || "Organization" },
              { key: "c", header: "Date", render: (x) => x.createdAt },
              { key: "f", header: "Format", render: (x) => x.format },
              { key: "s", header: "Status", render: (x) => demo ? modeText("Mock preview", "—") : ((x as unknown as { status?: string }).status ?? "COMPLETED") },
              {
                key: "g",
                header: "Export",
                render: (x) => demo
                  ? <button className="btn h-7" disabled title="Export available after backend integration">Generate</button>
                  : <button className="btn h-7 btn-primary" onClick={() => downloadReport(x.id)}>Download</button>,
              },
            ]}
          />
        )}
      </QueryState>
      {!demo && complianceQ.data && (
        <Card className="mt-4">
          <h2 className="mb-2 font-medium">Grounded Compliance Control Mapping (Evidence Status Only)</h2>
          <ResponsiveData
            caption="Compliance Controls"
            rows={complianceQ.data}
            rowKey={(c) => `${c.framework}-${c.controlId}`}
            cardTitle={(c) => c.controlTitle}
            columns={[
              { key: "fw", header: "Framework", render: (c) => c.framework },
              { key: "id", header: "Control", render: (c) => c.controlId },
              { key: "t", header: "Control Title", render: (c) => c.controlTitle },
              { key: "st", header: "Evidence Status", render: (c) => <span className="rounded bg-elevated px-2 py-0.5 text-[11px] font-medium">{c.evidenceStatus}</span> },
              { key: "sum", header: "Evidence Summary", render: (c) => c.evidenceSummary },
            ]}
          />
        </Card>
      )}
    </>
  );
}
export function ReportDetailPage() {
  const { reportId } = useParams(); const q = useQuery({ queryKey: ["reports"], queryFn: () => api.reports.list() });
  return <><PageHeader title="Report preview" /><DemoBanner>Generated from mock frontend data. Export is a placeholder.</DemoBanner><QueryState q={q}>{(r) => { const x = r.find((i) => i.id === reportId); return x ? <Card><h2 className="font-medium">{x.name}</h2><p className="text-muted">Format (future): {x.format}. {modeText("Includes mock severity counts, policy gate result and remediation summary.", "Includes severity counts, policy gate result and remediation summary.")}</p></Card> : <EmptyState title="Report not found" />; }}</QueryState></>;
}

export function NotificationsPage() {
  const demo = isDemoMode();
  const q = useQuery({ queryKey: ["notifications"], queryFn: () => api.notifications.list() }); const qc = useQueryClient();
  const [sev, setSev] = useState("All"); const [read, setRead] = useState("All");
  const mark = useMutation({ mutationFn: (id: string) => api.notifications.markRead(id), onSuccess: () => qc.invalidateQueries({ queryKey: ["notifications"] }) });
  const markAll = useMutation({ mutationFn: () => api.notifications.markAllRead!(), onSuccess: () => qc.invalidateQueries({ queryKey: ["notifications"] }) });
  return <><PageHeader title="Notifications" subtitle={demo ? undefined : "Live security, CI/CD enforcement, credential, and webhook alerts"} actions={!demo && api.notifications.markAllRead ? <button className="btn" onClick={() => markAll.mutate()}>Mark all read</button> : undefined} />
    {demo && <DemoBanner>MOCK DATA — example notifications.</DemoBanner>}
    <div className="mb-3 flex gap-2"><div className="w-36"><SelectField id="ns" label="Severity" value={sev} onChange={setSev} options={["All", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]} /></div><div className="w-32"><SelectField id="nr" label="Status" value={read} onChange={setRead} options={["All", "Unread", "Read"]} /></div></div>
    <QueryState q={q}>{(n) => { const rows = n.filter((x) => (sev === "All" || x.severity === sev) && (read === "All" || (read === "Read") === x.read)); return rows.length ? <ul className="space-y-2">{rows.map((x) => <li key={x.id} className="card flex items-center justify-between gap-2 p-3"><div><div className="flex items-center gap-2"><SeverityBadge severity={x.severity} /><b className="text-[13px]">{x.type}</b>{!x.read && <span className="text-[11px] text-brand">● unread</span>}</div><div className="text-[13px] text-muted">{x.message} · {x.at}</div></div>{!x.read && <button className="btn" onClick={() => mark.mutate(x.id)}>Mark read</button>}</li>)}</ul> : <EmptyState title="No notifications match" />; }}</QueryState></>;
}

const SET_TABS = ["General", "Appearance", "Notifications", "Schedules", "Backend", "Security", "About"];
export function SettingsPage() {
  const { mode } = useAuth(); const status = useBackendStatus(); const health = useQuery({ queryKey: ["health"], queryFn: () => api.health.check(), enabled: mode === "backend", retry: 0 });
  const schedQ = useQuery({ queryKey: ["scan-schedules"], queryFn: () => api.schedules!.list(), enabled: mode === "backend" && !!api.schedules });
  const qc = useQueryClient(); const { projectId } = useProject();
  const [schedName, setSchedName] = useState("");
  const createSched = useMutation({
    mutationFn: () => api.schedules!.create({ projectId, targetType: "PROJECT_SOURCE", name: schedName.trim(), cadence: "DAILY", environment: "PRODUCTION" }),
    onSuccess: () => { setSchedName(""); qc.invalidateQueries({ queryKey: ["scan-schedules"] }); },
  });
  const reassessMut = useMutation({ mutationFn: () => api.schedules!.triggerReassessment(projectId) });
  const [tab, setTab] = useState("General"); const { theme, setTheme } = useTheme(); const [n, setN] = useState({ critical: true, gate: true, scan: false });
  return <><PageHeader title="Settings" /><Tabs tabs={SET_TABS} value={tab} onChange={setTab} />
    <Card className="max-w-xl"><TabPanel tabs={SET_TABS} value={tab} className="space-y-3">
      {tab === "General" && <p className="text-muted">{modeText("Workspace preferences (demo, not persisted).", "Workspace preferences.")}</p>}
      {tab === "Appearance" && <div role="radiogroup" aria-label="Theme" className="flex gap-2">{(["system", "dark", "light"] as const).map((t) => <button key={t} role="radio" aria-checked={theme === t} className={`btn capitalize ${theme === t ? "border-brand text-brand" : ""}`} onClick={() => setTheme(t)}>{t}</button>)}</div>}
      {tab === "Notifications" && <><CheckboxField label="New critical finding" checked={n.critical} onChange={(v) => setN({ ...n, critical: v })} /><CheckboxField label="Policy gate failed" checked={n.gate} onChange={(v) => setN({ ...n, gate: v })} /><CheckboxField label="Scan complete" checked={n.scan} onChange={(v) => setN({ ...n, scan: v })} /></>}
      {tab === "Schedules" && (mode === "backend" ? <div className="space-y-3">
        <div className="flex flex-wrap gap-2"><input className="input flex-1" placeholder="Daily Security Scan" value={schedName} onChange={(e) => setSchedName(e.target.value)} /><button className="btn btn-primary" disabled={!schedName.trim() || !projectId || createSched.isPending} onClick={() => createSched.mutate()}>Add Daily Schedule</button><button className="btn" onClick={() => reassessMut.mutate()}>Run Reassessment</button></div>
        <ul className="space-y-1 text-[13px]">{(schedQ.data ?? []).map((s) => <li key={s.id} className="flex justify-between rounded border border-line px-2 py-1"><span>{s.name} ({s.cadence})</span><span className="mono text-muted">{s.lastRunStatus || s.nextRunAt.slice(0, 10)}</span></li>)}</ul>
      </div> : <p className="text-muted">Scheduled scans and continuous reassessment run only in backend mode.</p>)}
      {tab === "Security" && <p className="text-muted">Frontend permissions are UX only; the backend must enforce authorization.</p>}
      {tab === "Backend" && <dl className="grid grid-cols-[140px_1fr] gap-2 text-[13px]"><dt className="text-muted">Mode</dt><dd>{mode === "demo" ? "Demo (mock adapter)" : "Backend (Spring adapter)"}</dd><dt className="text-muted">API base URL</dt><dd className="mono">{(import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "/api/v1"}</dd><dt className="text-muted">Connection status</dt><dd>{STATUS_LABEL[status]}</dd><dt className="text-muted">Last health check</dt><dd>{health.data?.checkedAt ?? "—"}</dd></dl>}
      {tab === "About" && <p className="text-muted">DeployShield frontend 0.2.0.{isDemoMode() ? " Demo build — mock data only." : ""}</p>}
    </TabPanel></Card></>;
}

export function AdminPage({ section }: { section: "users" | "roles" | "scanner-health" | "risk-profiles" | "system" }) {
  const { can, user: currentUser } = useAuth();
  const qc = useQueryClient();
  const [adminErr, setAdminErr] = useState<string>();
  const users = useQuery({ queryKey: ["admin-users"], queryFn: () => api.admin.users(), enabled: section === "users" && can("admin:view") });
  const health = useQuery({ queryKey: ["admin-scanner-health"], queryFn: () => api.admin.scannerHealth(), enabled: section === "scanner-health" && can("admin:view") });
  const intelHealth = useQuery({
    queryKey: ["admin-intelligence-health"],
    queryFn: () => (api.admin.intelligenceHealth ? api.admin.intelligenceHealth() : Promise.resolve([])),
    enabled: section === "scanner-health" && can("admin:view"),
  });
  const intelHistory = useQuery({
    queryKey: ["admin-intelligence-history"],
    queryFn: () => (api.admin.intelligenceHistory ? api.admin.intelligenceHistory() : Promise.resolve([])),
    enabled: section === "scanner-health" && can("admin:view") && !isDemoMode(),
  });
  const roleMut = useMutation({
    mutationFn: ({ id, role }: { id: string; role: Role }) => api.admin.updateUserRole(id, role),
    onSuccess: () => { setAdminErr(undefined); qc.invalidateQueries({ queryKey: ["admin-users"] }); },
    onError: (e) => setAdminErr((e as Error).message),
  });
  const statusMut = useMutation({
    mutationFn: ({ id, active }: { id: string; active: boolean }) => api.admin.updateUserStatus(id, active),
    onSuccess: () => { setAdminErr(undefined); qc.invalidateQueries({ queryKey: ["admin-users"] }); },
    onError: (e) => setAdminErr((e as Error).message),
  });
  const dbUpdateMut = useMutation({
    mutationFn: () => (api.admin.updateScannerDb ? api.admin.updateScannerDb() : api.admin.scannerHealth()),
    onSuccess: () => { setAdminErr(undefined); qc.invalidateQueries({ queryKey: ["admin-scanner-health"] }); qc.invalidateQueries({ queryKey: ["scan-worker-health"] }); },
    onError: (e) => setAdminErr((e as Error).message),
  });
  const intelSyncMut = useMutation({
    mutationFn: (provider?: string) => (api.admin.syncIntelligence ? api.admin.syncIntelligence(provider) : Promise.resolve([])),
    onSuccess: () => {
      setAdminErr(undefined);
      qc.invalidateQueries({ queryKey: ["admin-intelligence-health"] });
      qc.invalidateQueries({ queryKey: ["admin-intelligence-history"] });
    },
    onError: (e) => setAdminErr((e as Error).message),
  });
  if (!can("admin:view")) return <p role="alert" className="text-danger">Administrator role required (UX guard; backend enforces).</p>;
  return <><PageHeader title={section.replace("-", " ")} actions={section === "scanner-health" && !isDemoMode() && (
    <div className="flex flex-wrap gap-2">
      <button className="btn" disabled={intelSyncMut.isPending} onClick={() => intelSyncMut.mutate(undefined)}>{intelSyncMut.isPending ? "Syncing intel feeds…" : "Sync Intelligence Feeds"}</button>
      <button className="btn btn-primary" disabled={dbUpdateMut.isPending} onClick={() => dbUpdateMut.mutate()}>{dbUpdateMut.isPending ? "Updating DB cache…" : "Update vulnerability DB"}</button>
    </div>
  )} /><DemoBanner>Demo admin area — mock data.</DemoBanner>
    {adminErr && <p role="alert" className="mb-3 rounded-lg border border-danger/40 bg-danger/10 p-2 text-[13px] text-danger">{adminErr}</p>}
    {section === "users" && <QueryState q={users}>{(u) => <DataTable caption="Users" rows={u} rowKey={(x) => x.id} columns={[
      { key: "n", header: "Name", render: (x) => x.name },
      { key: "e", header: "Email", render: (x) => x.email },
      { key: "r", header: "Role", render: (x) => (
        <select aria-label={`Role for ${x.email}`} className="input h-8 w-40" value={x.role} disabled={roleMut.isPending || x.id === currentUser?.id} onChange={(e) => roleMut.mutate({ id: x.id, role: e.target.value as Role })}>
          {(["Developer", "Security Analyst", "Reviewer", "Administrator"] as Role[]).map((r) => <option key={r} value={r}>{r}</option>)}
        </select>
      ) },
      { key: "a", header: "Status", render: (x) => (
        <button className="btn h-8" disabled={statusMut.isPending || x.id === currentUser?.id} onClick={() => statusMut.mutate({ id: x.id, active: !x.active })}>
          {x.active ? "Active" : "Disabled"}
        </button>
      ) },
    ]} />}</QueryState>}
    {section === "roles" && <div className="grid gap-3 md:grid-cols-2">{Object.entries(ROLE_PERMISSIONS).map(([r, p]) => <Card key={r}><h2 className="font-medium">{r}</h2><ul className="mono mt-2 text-muted">{p.map((x) => <li key={x}>{x}</li>)}</ul></Card>)}</div>}
    {section === "scanner-health" && (
      <div className="space-y-4">
        <QueryState q={health}>{(h) => <DataTable caption="Scanner health" rows={h} rowKey={(x) => x.name} columns={[
          { key: "n", header: "Scanner", render: (x) => x.name },
          { key: "s", header: "Status", render: (x) => x.status },
          { key: "v", header: "Version", render: (x) => x.version ?? "—" },
          { key: "w", header: "Worker / Queue", render: (x) => x.workerStatus ? `${x.workerStatus} (Q:${x.queueSize ?? 0} / R:${x.runningCount ?? 0})` : "—" },
          { key: "db", header: "DB / Rules", render: (x) => x.dbVersion ?? "—" },
          { key: "u", header: "Last update", render: (x) => x.updatedAt ?? "—" },
          { key: "err", header: "Notes", render: (x) => x.errorMessage ?? "—" },
        ]} />}</QueryState>
        <Card className="space-y-3">
          <h2 className="font-medium">Vulnerability Intelligence Providers</h2>
          <QueryState q={intelHealth}>{(items) => (
            <DataTable caption="Intelligence providers" rows={items} rowKey={(x) => x.providerKey} columns={[
              { key: "p", header: "Provider", render: (x) => <span><strong>{x.displayName}</strong> <span className="mono text-[11px] text-muted">({x.providerKey})</span></span> },
              { key: "f", header: "Freshness", render: (x) => <span className="mono">{x.freshnessStatus}</span> },
              { key: "r", header: "Records", render: (x) => x.recordCount },
              { key: "v", header: "Version / Synced", render: (x) => x.lastSyncSucceededAt ? x.lastSyncSucceededAt.slice(0, 19).replace("T", " ") : (x.providerVersion ?? "—") },
              { key: "a", header: "Attribution / Errors", render: (x) => <span className="text-[12px] text-muted">{x.lastError ?? x.attributionNotice ?? "—"}</span> },
            ]} />
          )}</QueryState>
          {!isDemoMode() && intelHistory.data && intelHistory.data.length > 0 && (
            <div>
              <h3 className="mb-1 text-[13px] font-medium">Recent Sync History</h3>
              <ul className="space-y-1 text-[12px]">
                {intelHistory.data.slice(0, 6).map((h) => (
                  <li key={h.id} className="flex flex-wrap justify-between gap-2 rounded border border-line px-2 py-1">
                    <span className="mono">{h.providerKey} · {h.status} · {h.triggerType} ({h.recordsUpdated} records)</span>
                    <span className="text-muted">{h.startedAt.slice(0, 19).replace("T", " ")}{h.errorMessage ? ` · ${h.errorMessage}` : ""}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </Card>
      </div>
    )}
    {section === "risk-profiles" && <RiskProfilesAdminSection />}
    {section === "system" && <Card><fieldset disabled className="space-y-2 opacity-70"><legend className="font-medium">System configuration (read-only)</legend><input className="input" aria-label="Retention days" value="Not available" readOnly /><p className="text-[12px] text-muted">Editable after backend implementation.</p></fieldset></Card>}</>;
}
export function AuditPage() {
  const { can } = useAuth();
  const allowed = can("admin:view");
  const [action, setAction] = useState(""); const [actor, setActor] = useState(""); const [result, setResult] = useState("All");
  // Admin/system audit log. Frontend guard is UX only; the backend must enforce RBAC on GET /admin/audit.
  const q = useQuery({
    queryKey: ["audit", action, actor, result],
    queryFn: () => api.admin.audit({ action: action || undefined, actor: actor || undefined, result: result === "All" ? undefined : result }),
    enabled: allowed,
  });
  if (!allowed) return <p role="alert" className="text-danger">Administrator role required to view the system audit log.</p>;
  return <><PageHeader title="System audit" /><DemoBanner>Demo audit records — mock data.</DemoBanner>
    <div className="mb-3 flex flex-wrap items-end gap-2">
      <SearchInput label="Filter action" value={action} onChange={setAction} />
      <SearchInput label="Filter actor" value={actor} onChange={setActor} />
      <div className="w-36"><SelectField id="aud-res" label="Result" value={result} onChange={setResult} options={["All", "Success", "Denied"]} /></div>
    </div>
    <QueryState q={q} isEmpty={(a) => !a.length}>{(a) => <ResponsiveData caption="Audit events" rows={a} rowKey={(x) => x.id} cardTitle={(x) => x.action} columns={[{ key: "t", header: "Time", sort: (x) => x.time, render: (x) => x.time }, { key: "a", header: "Actor", render: (x) => x.actor }, { key: "ac", header: "Action", render: (x) => x.action }, { key: "r", header: "Resource", render: (x) => x.resource }, { key: "p", header: "Project", render: (x) => x.project }, { key: "s", header: "Result", render: (x) => x.result }]} />}</QueryState></>;
}
