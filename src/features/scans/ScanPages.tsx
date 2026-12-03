import { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { z } from "zod";
import { api } from "@/services/adapters";
import { isDemoMode, modeText } from "@/lib/demo/mode";
import { useAuth, useProject } from "@/app/providers";
import { useScans } from "@/hooks/useApi";
import { Card, CheckboxField, FormField, ResponsiveData, DemoBanner, PageHeader, QueryState, RadioCard, SelectField, Spinner } from "@/components/ui";
import type { Environment, ProjectSource, ScanEvent } from "@/types";
import { STAGES } from "@/mocks/data";

const SCANNERS = [["Vulnerabilities", "Known CVEs in packages"], ["Misconfigurations", "IaC and Dockerfile checks"], ["Secrets", "Hardcoded credentials"], ["SBOM", "Component inventory"]];
const STEPS = ["Target", "Scanners", "Environment", "Policy", "Review"];

const repoSchema = z.string().trim().url("Enter a valid URL").refine((u) => /^https:\/\//i.test(u) || /^git@/.test(u), "Use an https:// repository URL");
const TARGETS: { id: "ZIP" | "GIT" | "LOCAL" | "CONTAINER"; title: string; available: boolean }[] = [
  { id: "ZIP", title: "Upload ZIP", available: true }, { id: "GIT", title: "Git repository", available: true },
  { id: "LOCAL", title: "Local folder", available: false }, { id: "CONTAINER", title: "Container image", available: false },
];
export function ScanWizardPage() {
  const nav = useNavigate(); const { can } = useAuth(); const { projectId, projects } = useProject(); const demo = isDemoMode();
  const [step, setStep] = useState(0); const [target, setTarget] = useState<"ZIP" | "GIT">("ZIP"); const [scanners, setScanners] = useState<string[]>(["Vulnerabilities", "SBOM"]);
  const [env, setEnv] = useState<Environment>("Production"); const [profile, setProfile] = useState("Production");
  const [file, setFile] = useState<File>(); const [repoUrl, setRepoUrl] = useState(""); const [source, setSource] = useState<ProjectSource>(); const [srcErr, setSrcErr] = useState<string>(); const [srcBusy, setSrcBusy] = useState(false);
  const [busy, setBusy] = useState(false); const [startErr, setStartErr] = useState<string>();
  if (!can("scan:start")) return <><PageHeader title="New scan" /><p role="alert" className="text-danger">Your role cannot start scans.</p></>;
  const attach = async () => {
    setSrcErr(undefined); setSrcBusy(true);
    try {
      if (target === "ZIP") { if (!file) throw new Error("Choose a .zip file first."); setSource((await api.projects.uploadZip(projectId, file)).source); }
      else { const r = repoSchema.safeParse(repoUrl); if (!r.success) throw new Error(r.error.issues[0].message); setSource((await api.projects.connectRepository(projectId, r.data)).source); }
    } catch (e) { setSrcErr((e as Error).message); } finally { setSrcBusy(false); }
  };
  const chooseTarget = (t: "ZIP" | "GIT") => { setTarget(t); setSource(undefined); setSrcErr(undefined); };
  return (
    <>
      <PageHeader title="New scan" subtitle={`Project: ${projects.find((p) => p.id === projectId)?.name ?? "—"}`} />
      <DemoBanner>Demo mode — starting a scan runs a simulated event stream. No real scan occurs and no file contents are read.</DemoBanner>
      <ol className="mb-4 flex items-center gap-1 overflow-x-auto" aria-label="Wizard steps">{STEPS.map((s, i) => <li key={s} aria-current={i === step ? "step" : undefined} className="flex items-center gap-1"><span className={`flex items-center gap-2 rounded-lg border px-3 py-1.5 text-[12px] transition-colors duration-200 ${i === step ? "border-brand bg-brand/10 text-brand" : i < step ? "border-success/40 text-success" : "border-line text-muted"}`}><span aria-hidden>{i < step ? "✔" : i + 1}</span>{s}<span className="sr-only">{i < step ? " (done)" : i === step ? " (current)" : ""}</span></span>{i < STEPS.length - 1 && <span aria-hidden className={`h-px w-4 ${i < step ? "bg-success" : "bg-line"}`} />}</li>)}</ol>
      <Card className="max-w-2xl space-y-3">
        {step === 0 && <div className="space-y-3">
          <div role="radiogroup" aria-label="Target type" className="grid gap-2 sm:grid-cols-2">{TARGETS.map((t) => <RadioCard key={t.id} title={t.title} disabled={!t.available} hint={t.available ? (t.id === "ZIP" ? (demo ? "Demo-only: file contents are never read" : "Upload an archive") : "Connect by URL") : "Coming after backend support"} selected={target === t.id} onSelect={() => t.available && chooseTarget(t.id as "ZIP" | "GIT")} />)}</div>
          {target === "ZIP" ? <FormField id="zip" label="ZIP file" hint="Max size is enforced by the backend."><input id="zip" type="file" accept=".zip,application/zip" onChange={(e) => { setFile(e.target.files?.[0]); setSource(undefined); }} /></FormField>
            : <FormField id="repo" label="Repository URL" error={srcErr && target === "GIT" ? srcErr : undefined}><input id="repo" className="input" inputMode="url" placeholder="https://github.com/org/repo" value={repoUrl} onChange={(e) => { setRepoUrl(e.target.value); setSource(undefined); }} aria-describedby={srcErr ? "repo-err" : undefined} /></FormField>}
          {srcErr && target === "ZIP" && <p role="alert" className="text-[12px] text-danger">{srcErr}</p>}
          <button className="btn" disabled={srcBusy || !!source} onClick={attach}>{srcBusy && <Spinner />}{source ? "Source attached" : target === "ZIP" ? "Attach ZIP" : "Connect repository"}</button>
          {source && <p role="status" className="mono text-success">✔ {source.type}: {source.label}{source.fileCount !== undefined ? ` (${source.fileCount} files)` : ""}{source.commitSha ? ` @ ${source.commitSha.slice(0, 8)}` : ""}{source.mock ? " (mock source — nothing was uploaded)" : ""}</p>}
        </div>}
        {step === 1 && <div className="grid gap-2 sm:grid-cols-2">{SCANNERS.map(([n, h]) => <div key={n} className="card p-3"><CheckboxField label={n} checked={scanners.includes(n)} onChange={(c) => setScanners(c ? [...scanners, n] : scanners.filter((x) => x !== n))} /><p className="ml-6 text-[12px] text-muted">{h}</p></div>)}</div>}
        {step === 2 && <SelectField id="env" label="Environment" value={env} onChange={(v) => setEnv(v as Environment)} options={["Development", "Testing", "Production"]} />}
        {step === 3 && <SelectField id="profile" label="Policy profile" value={profile} onChange={setProfile} options={["Development", "Testing", "Production"]} />}
        {step === 4 && <div className="space-y-3"><dl className="grid grid-cols-2 gap-2 text-[13px]"><dt className="text-muted">Source</dt><dd className="mono break-all">{source ? `${source.type}: ${source.label}` : "—"}</dd><dt className="text-muted">Scanners</dt><dd>{scanners.join(", ") || "None"}</dd><dt className="text-muted">Environment</dt><dd>{env}</dd><dt className="text-muted">Policy</dt><dd>{profile}</dd></dl>
          {!demo && <p role="note" className="rounded-lg border border-info/40 bg-info/10 p-3 text-[12px] text-info">Scan execution engine will be enabled in Phase 3 after scanner integration. Your attached source and static inventory are saved.</p>}
        </div>}
        {startErr && <p role="alert" className="text-[12px] text-danger">{startErr}</p>}
        <div className="flex justify-between"><button className="btn" disabled={step === 0} onClick={() => setStep(step - 1)}>Back</button>
          {step < 4 ? <button className="btn btn-primary" disabled={(step === 0 && !source) || (step === 1 && !scanners.length)} onClick={() => setStep(step + 1)}>Next</button>
            : <button className="btn btn-primary" disabled={busy || !source || !demo} onClick={async () => { if (!source || !demo) return; setBusy(true); setStartErr(undefined); try { const r = await api.scans.start({ projectId, sourceId: source.id, scanners, environment: env, policyProfile: profile }); nav(`/app/scans/${r.scanId}`); } catch (e) { setStartErr((e as Error).message); setBusy(false); } }}>{busy && <Spinner />}{modeText("Start demo scan", "Scan available in Phase 3")}</button>}</div>
      </Card>
    </>
  );
}

interface LogLine { t: string; text: string }
export function ScanProgressPage() {
  const { scanId = "" } = useParams(); const [events, setEvents] = useState<ScanEvent[]>([]); const [label, setLabel] = useState("Connecting…"); const [start] = useState(Date.now()); const [elapsed, setElapsed] = useState(0);
  const [done, setDone] = useState<string>(); const handle = useRef<{ close(): void }>();
  useEffect(() => {
    const h = api.scans.events(scanId, (e) => { setEvents((p) => [...p, e]); if (["SCAN_COMPLETED", "SCAN_FAILED", "SCAN_CANCELLED"].includes(e.type)) setDone(e.type); });
    handle.current = h; setLabel(h.label); return () => h.close();
  }, [scanId]);
  useEffect(() => { if (done) return; const t = setInterval(() => setElapsed(Math.floor((Date.now() - start) / 1000)), 500); return () => clearInterval(t); }, [done, start]);
  const completed = new Set(events.filter((e) => e.type === "STAGE_COMPLETED").map((e) => e.stage)); const current = [...events].reverse().find((e) => e.stage && !completed.has(e.stage))?.stage;
  const pct = done === "SCAN_COMPLETED" ? 100 : Math.round((completed.size / STAGES.length) * 100);
  const logs: LogLine[] = events.filter((e) => e.message).map((e) => ({ t: e.timestamp.slice(11, 19), text: e.message! }));
  const C = 2 * Math.PI * 46;
  return (
    <>
      <PageHeader title={`Scan ${scanId}`} actions={<><span className="rounded-md border border-info/40 bg-info/10 px-2 py-1 text-[12px] text-info" aria-label="Event stream status">{label}</span>
        {!done && <button className="btn btn-danger" onClick={() => { api.scans.cancel(scanId).catch(() => setLabel("Cancel request failed")); }}>Cancel</button>}<Link className="btn" to="/app/scans">Run in background</Link></>} />
      <DemoBanner>Mock scan output — simulated events only. No real scan occurred.</DemoBanner>
      <div className="grid gap-3 lg:grid-cols-3">
        <Card className="relative flex flex-col items-center gap-2 overflow-hidden">
          <svg viewBox="0 0 110 110" className="h-32 w-32" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label="Scan progress"><circle cx="55" cy="55" r="46" fill="none" stroke="rgb(var(--border))" strokeWidth="9" /><circle cx="55" cy="55" r="46" fill="none" stroke="rgb(var(--brand))" strokeWidth="9" strokeLinecap="round" strokeDasharray={C} strokeDashoffset={C - (C * pct) / 100} transform="rotate(-90 55 55)" /><text x="55" y="60" textAnchor="middle" fill="rgb(var(--text-primary))" fontSize="20" fontWeight="600">{pct}%</text></svg>
          <div className="text-muted" aria-live="polite">Findings discovered{isDemoMode() ? " (mock)" : ""}: {events.filter((e) => e.type === "FINDING_DISCOVERED").length}</div><div className="text-muted">Elapsed {elapsed}s · {done ? done.replace("SCAN_", "").toLowerCase() : "running"}</div>
          {done === "SCAN_COMPLETED" && <div className="flex gap-2"><Link className="btn btn-primary" to="/app/findings">View findings</Link><Link className="btn" to="/app/policy-gates">Policy gate</Link></div>}
        </Card>
        <Card><h2 className="mb-2 font-medium">Stages</h2><ol className="space-y-1">{STAGES.map((s) => <li key={s} className="flex items-center gap-2 text-[13px]"><span aria-hidden>{completed.has(s) ? "✔" : s === current ? "…" : "○"}</span><span className={completed.has(s) ? "" : "text-muted"}>{s}</span><span className="sr-only">{completed.has(s) ? "completed" : s === current ? "in progress" : "pending"}</span></li>)}</ol></Card>
        <Card><h2 className="mb-2 font-medium">Live log {isDemoMode() && <span className="text-[11px] text-info">(Mock scan output)</span>}</h2>
          <pre className="mono h-64 overflow-y-auto whitespace-pre-wrap rounded-lg border border-line bg-[rgb(5_13_23)] p-3 text-[#9fe9e0]" aria-live="polite" aria-label="Scan event console">{logs.map((l) => `${l.t}  ${l.text}`).join("\n")}</pre></Card>
      </div>
    </>
  );
}
export function ScansListPage() {
  const q = useScans();
  return <><PageHeader title="Scans" actions={<Link className="btn btn-primary" to="/app/scans/new">New scan</Link>} /><DemoBanner>MOCK DATA — demo scan history.</DemoBanner>
    <QueryState q={q} isEmpty={(d) => !d.length}>{(s) => <ResponsiveData caption="Scans" rows={s} rowKey={(r) => r.id} cardTitle={(r) => <Link className="text-brand" to={`/app/scans/${r.id}`}>{r.projectName} · {r.id}</Link>} columns={[{ key: "id", header: "Scan", render: (r) => <Link className="text-brand" to={`/app/scans/${r.id}`}>{r.id}</Link> }, { key: "p", header: "Project", render: (r) => r.projectName }, { key: "s", header: "Status", render: (r) => r.status }, { key: "t", header: "Started", sort: (r) => r.startedAt, render: (r) => r.startedAt }, { key: "f", header: "Findings", render: (r) => r.findings }]} />}</QueryState></>;
}
