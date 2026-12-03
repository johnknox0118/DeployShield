import { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { z } from "zod";
import { api } from "@/services/adapters";
import { isDemoMode, modeText } from "@/lib/demo/mode";
import { useAuth, useProject } from "@/app/providers";
import { useScans } from "@/hooks/useApi";
import { Card, CheckboxField, FormField, ResponsiveData, DemoBanner, EmptyState, PageHeader, QueryState, RadioCard, SelectField, Spinner, StatusBadge } from "@/components/ui";
import type { Environment, ProjectSource, ScanEvent, ScanSummary, ScannerHealthItem } from "@/types";
import { BACKEND_SCAN_STAGES, DEMO_SCAN_STAGES } from "./scanStages";

const SCANNERS = [
  ["Vulnerabilities", "Known CVEs in dependencies & lockfiles (Trivy offline DB)"],
  ["Misconfigurations", "Dockerfile, Compose, Kubernetes & IaC checks (Trivy + static rules)"],
  ["Secrets", "Hardcoded credentials & key pattern detection (redacted evidence)"],
  ["SBOM", "CycloneDX component inventory & vulnerability cross-reference"],
];
const STEPS = ["Target", "Scanners", "Environment", "Policy", "Review"];

const repoSchema = z.string().trim().url("Enter a valid URL").refine((u) => /^https:\/\//i.test(u), "Use an https:// repository URL");
const TARGETS: { id: "ZIP" | "GIT" | "LOCAL" | "CONTAINER"; title: string; available: boolean }[] = [
  { id: "ZIP", title: "Upload ZIP", available: true },
  { id: "GIT", title: "Git repository", available: true },
  { id: "LOCAL", title: "Local folder", available: false },
  { id: "CONTAINER", title: "Container image", available: false },
];

export function ScanWizardPage() {
  const nav = useNavigate();
  const qc = useQueryClient();
  const { can } = useAuth();
  const { projectId, projects, setProjectId } = useProject();
  const demo = isDemoMode();
  const [step, setStep] = useState(0);
  const [target, setTarget] = useState<"ZIP" | "GIT">("ZIP");
  const [scanners, setScanners] = useState<string[]>(["Vulnerabilities", "Misconfigurations", "Secrets", "SBOM"]);
  const [env, setEnv] = useState<Environment>("Production");
  const [profile, setProfile] = useState("Production");
  const [file, setFile] = useState<File>();
  const [repoUrl, setRepoUrl] = useState("");
  const [source, setSource] = useState<ProjectSource>();
  const [srcErr, setSrcErr] = useState<string>();
  const [srcBusy, setSrcBusy] = useState(false);
  const [busy, setBusy] = useState(false);
  const [startErr, setStartErr] = useState<string>();

  const allowedToStart = can("scan:start");

  const sourcesQuery = useQuery({
    queryKey: ["project-sources", projectId],
    queryFn: () => api.projects.sources(projectId),
    enabled: !demo && !!projectId && allowedToStart,
  });

  const scannerHealthQuery = useQuery({
    queryKey: ["scan-worker-health"],
    queryFn: () => (api.scans.health ? api.scans.health() : api.admin.scannerHealth()),
    enabled: !demo && allowedToStart,
    retry: 0,
  });

  useEffect(() => {
    setSource(undefined);
    setSrcErr(undefined);
  }, [projectId]);

  if (!allowedToStart) {
    return (
      <>
        <PageHeader title="New scan" />
        <p role="alert" className="text-danger">Your role cannot start scans.</p>
      </>
    );
  }

  const readySources = (sourcesQuery.data ?? []).filter((s) => s.status === "READY");
  const trivyItem: ScannerHealthItem | undefined = (scannerHealthQuery.data ?? []).find((x) =>
    x.name.toLowerCase().includes("trivy")
  );
  const trivyReady = demo ? true : trivyItem?.status === "Connected";
  const scannerHealthChecked = demo || !scannerHealthQuery.isLoading;
  const canSubmitRealScan =
    !!projectId &&
    !!source &&
    source.status === "READY" &&
    scanners.length > 0 &&
    (demo || (scannerHealthChecked && trivyReady));

  const attach = async () => {
    setSrcErr(undefined);
    setSrcBusy(true);
    try {
      if (target === "ZIP") {
        if (!file) throw new Error("Choose a .zip file first.");
        const res = await api.projects.uploadZip(projectId, file);
        setSource(res.source);
        qc.invalidateQueries({ queryKey: ["project-sources", projectId] });
      } else {
        const r = repoSchema.safeParse(repoUrl);
        if (!r.success) throw new Error(r.error.issues[0].message);
        const res = await api.projects.connectRepository(projectId, r.data);
        setSource(res.source);
        qc.invalidateQueries({ queryKey: ["project-sources", projectId] });
      }
    } catch (e) {
      setSrcErr((e as Error).message);
    } finally {
      setSrcBusy(false);
    }
  };

  const chooseTarget = (t: "ZIP" | "GIT") => {
    setTarget(t);
    setSource(undefined);
    setSrcErr(undefined);
  };

  const currentProject = projects.find((p) => p.id === projectId);

  return (
    <>
      <PageHeader
        title="New scan"
        subtitle={`Project: ${currentProject?.name ?? "—"}`}
      />
      <DemoBanner>Demo mode — starting a scan runs a simulated event stream. No real scan occurs and no file contents are read.</DemoBanner>
      {!demo && !projects.length && (
        <div role="alert" className="mb-4 rounded-lg border border-warning/40 bg-warning/10 p-3 text-[13px] text-warning">
          No project selected. <Link className="underline text-brand" to="/app/projects/new">Create a project</Link> first to attach a source and run a scan.
        </div>
      )}
      <ol className="mb-4 flex items-center gap-1 overflow-x-auto" aria-label="Wizard steps">
        {STEPS.map((s, i) => (
          <li key={s} aria-current={i === step ? "step" : undefined} className="flex items-center gap-1">
            <span className={`flex items-center gap-2 rounded-lg border px-3 py-1.5 text-[12px] transition-colors duration-200 ${i === step ? "border-brand bg-brand/10 text-brand" : i < step ? "border-success/40 text-success" : "border-line text-muted"}`}>
              <span aria-hidden>{i < step ? "✔" : i + 1}</span>
              {s}
              <span className="sr-only">{i < step ? " (done)" : i === step ? " (current)" : ""}</span>
            </span>
            {i < STEPS.length - 1 && <span aria-hidden className={`h-px w-4 ${i < step ? "bg-success" : "bg-line"}`} />}
          </li>
        ))}
      </ol>
      <Card className="max-w-2xl space-y-3">
        {step === 0 && (
          <div className="space-y-3">
            {!demo && projects.length > 0 && (
              <FormField id="scan-project" label="Project">
                <select id="scan-project" className="input" value={projectId} onChange={(e) => setProjectId(e.target.value)}>
                  {projects.map((p) => (
                    <option key={p.id} value={p.id}>{`${p.name} (${p.environment})`}</option>
                  ))}
                </select>
              </FormField>
            )}
            {!demo && readySources.length > 0 && (
              <div className="space-y-1.5 rounded-lg border border-line bg-elevated/40 p-3">
                <div className="text-[12px] font-medium text-muted">Select an existing READY source</div>
                <div className="flex flex-wrap gap-2">
                  {readySources.map((s) => (
                    <button
                      key={s.id}
                      type="button"
                      className={`btn h-8 text-[12px] ${source?.id === s.id ? "border-brand bg-brand/10 text-brand" : ""}`}
                      onClick={() => { setSource(s); setSrcErr(undefined); }}
                    >
                      {s.type}: {s.label} {s.fileCount !== undefined ? `(${s.fileCount} files)` : ""}
                    </button>
                  ))}
                </div>
              </div>
            )}
            <div role="radiogroup" aria-label="Target type" className="grid gap-2 sm:grid-cols-2">
              {TARGETS.map((t) => (
                <RadioCard
                  key={t.id}
                  title={t.title}
                  disabled={!t.available}
                  hint={t.available ? (t.id === "ZIP" ? (demo ? "Demo-only: file contents are never read" : "Upload a new .zip archive") : "Connect public https:// repository") : "Coming after backend support"}
                  selected={target === t.id}
                  onSelect={() => t.available && chooseTarget(t.id as "ZIP" | "GIT")}
                />
              ))}
            </div>
            {target === "ZIP" ? (
              <FormField id="zip" label="ZIP file" hint="Max size is enforced by the backend.">
                <input id="zip" type="file" accept=".zip,application/zip" onChange={(e) => { setFile(e.target.files?.[0]); setSource(undefined); }} />
              </FormField>
            ) : (
              <FormField id="repo" label="Repository URL" error={srcErr && target === "GIT" ? srcErr : undefined}>
                <input
                  id="repo"
                  className="input"
                  inputMode="url"
                  placeholder="https://github.com/org/repo"
                  value={repoUrl}
                  onChange={(e) => { setRepoUrl(e.target.value); setSource(undefined); }}
                  aria-describedby={srcErr ? "repo-err" : undefined}
                />
              </FormField>
            )}
            {srcErr && target === "ZIP" && <p role="alert" className="text-[12px] text-danger">{srcErr}</p>}
            <button className="btn" disabled={srcBusy || !projectId} onClick={attach}>
              {srcBusy && <Spinner />}
              {target === "ZIP" ? "Attach ZIP" : "Connect repository"}
            </button>
            {source && (
              <p role="status" className="mono text-success">
                ✔ {source.type}: {source.label}
                {source.fileCount !== undefined ? ` (${source.fileCount} files)` : ""}
                {source.commitSha ? ` @ ${source.commitSha.slice(0, 8)}` : ""}
                {source.mock ? " (mock source — nothing was uploaded)" : " · READY"}
              </p>
            )}
          </div>
        )}
        {step === 1 && (
          <div className="grid gap-2 sm:grid-cols-2">
            {SCANNERS.map(([n, h]) => (
              <div key={n} className="card p-3">
                <CheckboxField
                  label={n}
                  checked={scanners.includes(n)}
                  onChange={(c) => setScanners(c ? [...scanners, n] : scanners.filter((x) => x !== n))}
                />
                <p className="ml-6 text-[12px] text-muted">{h}</p>
              </div>
            ))}
          </div>
        )}
        {step === 2 && (
          <SelectField id="env" label="Environment" value={env} onChange={(v) => setEnv(v as Environment)} options={["Development", "Testing", "Production"]} />
        )}
        {step === 3 && (
          <SelectField id="profile" label="Policy profile" value={profile} onChange={setProfile} options={["Development", "Testing", "Production"]} />
        )}
        {step === 4 && (
          <div className="space-y-3">
            <dl className="grid grid-cols-2 gap-2 text-[13px]">
              <dt className="text-muted">Project</dt>
              <dd>{currentProject?.name ?? "—"}</dd>
              <dt className="text-muted">Source</dt>
              <dd className="mono break-all">{source ? `${source.type}: ${source.label}` : "—"}</dd>
              <dt className="text-muted">Scanners</dt>
              <dd>{scanners.join(", ") || "None"}</dd>
              <dt className="text-muted">Environment</dt>
              <dd>{env}</dd>
              <dt className="text-muted">Policy profile</dt>
              <dd>{profile}</dd>
              {!demo && (
                <>
                  <dt className="text-muted">Scanner worker</dt>
                  <dd className={trivyReady ? "text-success" : "text-danger"}>
                    {scannerHealthQuery.isLoading ? "Checking..." : trivyItem ? `${trivyItem.status}${trivyItem.version ? ` (Trivy v${trivyItem.version})` : ""}` : "Unavailable"}
                  </dd>
                </>
              )}
            </dl>
            {!demo && !scannerHealthQuery.isLoading && !trivyReady && (
              <p role="alert" className="rounded-lg border border-danger/40 bg-danger/10 p-3 text-[12px] text-danger">
                {trivyItem?.errorMessage ?? "Scanner worker or vulnerability DB cache is not ready. Contact an administrator to verify /admin/scanner-health."}
              </p>
            )}
          </div>
        )}
        {startErr && <p role="alert" className="text-[12px] text-danger">{startErr}</p>}
        <div className="flex justify-between">
          <button className="btn" disabled={step === 0} onClick={() => setStep(step - 1)}>Back</button>
          {step < 4 ? (
            <button
              className="btn btn-primary"
              disabled={(step === 0 && (!source || source.status !== "READY" || !projectId)) || (step === 1 && !scanners.length)}
              onClick={() => setStep(step + 1)}
            >
              Next
            </button>
          ) : (
            <button
              className="btn btn-primary"
              disabled={busy || !canSubmitRealScan}
              onClick={async () => {
                if (!source || !canSubmitRealScan) return;
                setBusy(true);
                setStartErr(undefined);
                try {
                  const r = await api.scans.start({ projectId, sourceId: source.id, scanners, environment: env, policyProfile: profile });
                  qc.invalidateQueries({ queryKey: ["scans"] });
                  nav(`/app/scans/${r.scanId}`);
                } catch (e) {
                  setStartErr((e as Error).message);
                  setBusy(false);
                }
              }}
            >
              {busy && <Spinner />}
              {modeText("Start demo scan", "Start security scan")}
            </button>
          )}
        </div>
      </Card>
    </>
  );
}

interface LogLine { t: string; text: string }

export function ScanProgressPage() {
  const { scanId = "" } = useParams();
  const demo = isDemoMode();
  const qc = useQueryClient();
  const [events, setEvents] = useState<ScanEvent[]>([]);
  const [label, setLabel] = useState("Connecting…");
  const [start] = useState(Date.now());
  const [elapsed, setElapsed] = useState(0);
  const [done, setDone] = useState<string>();
  const [actionErr, setActionErr] = useState<string>();
  const handle = useRef<{ close(): void }>();

  const scanQuery = useQuery({
    queryKey: ["scan", scanId],
    queryFn: () => api.scans.get(scanId),
    enabled: !!scanId,
    refetchInterval: (q) => {
      const s = q.state.data as ScanSummary | undefined;
      return !demo && (!s || s.status === "RUNNING") ? 3000 : false;
    },
  });

  const scan = scanQuery.data;
  const stages = demo ? DEMO_SCAN_STAGES : BACKEND_SCAN_STAGES;

  useEffect(() => {
    setEvents([]);
    setDone(undefined);
    setActionErr(undefined);
  }, [scanId]);

  useEffect(() => {
    if (!scanId) return;
    const h = api.scans.events(scanId, (e) => {
      setEvents((p) => {
        if (p.some((existing) => existing.timestamp === e.timestamp && existing.type === e.type && existing.message === e.message && existing.stage === e.stage)) {
          return p;
        }
        return [...p, e];
      });
      if (["SCAN_COMPLETED", "SCAN_FAILED", "SCAN_CANCELLED"].includes(e.type)) {
        setDone(e.type);
        if (!demo) {
          qc.invalidateQueries({ queryKey: ["scan", scanId] });
          qc.invalidateQueries({ queryKey: ["scans"] });
          qc.invalidateQueries({ queryKey: ["findings"] });
          qc.invalidateQueries({ queryKey: ["projects"] });
          qc.invalidateQueries({ queryKey: ["sbom"] });
        }
      }
    });
    handle.current = h;
    setLabel(h.label);
    return () => h.close();
  }, [scanId, demo, qc]);

  useEffect(() => {
    if (done) return;
    const t = setInterval(() => setElapsed(Math.floor((Date.now() - start) / 1000)), 500);
    return () => clearInterval(t);
  }, [done, start]);

  if (!demo && scanQuery.isError) {
    return (
      <>
        <PageHeader title={`Scan ${scanId}`} />
        <EmptyState title="Scan unavailable" hint={(scanQuery.error as Error)?.message ?? "Scan could not be loaded."} />
      </>
    );
  }

  const completed = new Set(events.filter((e) => e.type === "STAGE_COMPLETED").map((e) => e.stage));
  const current = [...events].reverse().find((e) => e.stage && !completed.has(e.stage))?.stage ?? scan?.currentStage;
  const latestProgressEvent = [...events].reverse().find((e) => typeof e.progress === "number");
  const pct =
    done === "SCAN_COMPLETED"
      ? 100
      : !demo && typeof latestProgressEvent?.progress === "number"
        ? latestProgressEvent.progress
        : !demo && typeof scan?.progress === "number" && scan.progress > 0
          ? scan.progress
          : Math.round((completed.size / stages.length) * 100);

  const logs: LogLine[] = events
    .filter((e) => e.message)
    .map((e) => ({ t: e.timestamp.slice(11, 19), text: e.message! }));
  const C = 2 * Math.PI * 46;
  const terminalState = done ?? (scan && scan.status !== "RUNNING" ? `SCAN_${scan.status}` : undefined);
  const findingsTotal = !demo && scan ? scan.findings : events.filter((e) => e.type === "FINDING_DISCOVERED").length;
  const durationLabel = !demo && typeof scan?.durationMs === "number"
    ? `${(scan.durationMs / 1000).toFixed(2)}s`
    : `${elapsed}s`;

  return (
    <>
      <PageHeader
        title={scan ? `Scan ${scan.projectName}` : `Scan ${scanId}`}
        subtitle={scan ? `${scan.id} · ${scan.environment}${scan.sourceLabel ? ` · ${scan.sourceLabel}` : ""}` : undefined}
        actions={
          <>
            <span className="rounded-md border border-info/40 bg-info/10 px-2 py-1 text-[12px] text-info" aria-label="Event stream status">
              {label}
            </span>
            {!terminalState && (
              <button
                className="btn btn-danger"
                onClick={() => {
                  setActionErr(undefined);
                  api.scans.cancel(scanId).catch((e) => setActionErr((e as Error).message ?? "Cancel request failed"));
                }}
              >
                Cancel
              </button>
            )}
            <Link className="btn" to="/app/scans">
              {terminalState ? "All scans" : "Run in background"}
            </Link>
          </>
        }
      />
      <DemoBanner>Mock scan output — simulated events only. No real scan occurred.</DemoBanner>
      {actionErr && <p role="alert" className="mb-3 rounded-lg border border-danger/40 bg-danger/10 p-2 text-[13px] text-danger">{actionErr}</p>}
      {!demo && scan && (scan.status === "FAILED" || terminalState === "SCAN_FAILED") && (
        <div role="alert" className="mb-4 rounded-lg border border-danger/40 bg-danger/10 p-3 text-[13px] text-danger">
          <strong>Scan failed{scan.errorCode ? ` (${scan.errorCode})` : ""}:</strong> {scan.errorMessage ?? "The scanner worker failed before completion."}
        </div>
      )}
      {!demo && scan && scan.status === "COMPLETED" && scan.findings === 0 && (
        <div role="note" className="mb-4 rounded-lg border border-info/40 bg-info/10 p-3 text-[13px] text-info">
          No findings were detected by the selected scanners and static rules for this source. Zero findings indicates no matched detections within current rule/database coverage and does not certify a system completely risk-free.
        </div>
      )}

      {!demo && scan && (
        <div className="mb-3 grid gap-2 sm:grid-cols-4 lg:grid-cols-6">
          <Card className="p-3"><div className="text-[11px] text-muted">Status</div><div className="mt-1"><StatusBadge status={scan.status} /></div></Card>
          <Card className="p-3"><div className="text-[11px] text-muted">Total findings</div><div className="mono mt-1 text-lg font-semibold">{scan.findings}</div></Card>
          <Card className="p-3"><div className="text-[11px] text-muted">Critical / High</div><div className="mono mt-1 text-lg font-semibold text-sev-critical">{scan.criticalCount ?? 0} <span className="text-sev-high">/ {scan.highCount ?? 0}</span></div></Card>
          <Card className="p-3"><div className="text-[11px] text-muted">Medium / Low / Info</div><div className="mono mt-1 text-sm font-medium">{scan.mediumCount ?? 0} / {scan.lowCount ?? 0} / {scan.infoCount ?? 0}</div></Card>
          <Card className="p-3"><div className="text-[11px] text-muted">Scanner version</div><div className="mono mt-1 truncate text-xs">{scan.scannerVersion ?? "Pending"}</div></Card>
          <Card className="p-3"><div className="text-[11px] text-muted">Vuln DB metadata</div><div className="mono mt-1 truncate text-xs">{scan.dbVersion ?? "—"}</div></Card>
        </div>
      )}

      <div className="grid gap-3 lg:grid-cols-3">
        <Card className="relative flex flex-col items-center gap-2 overflow-hidden">
          <svg viewBox="0 0 110 110" className="h-32 w-32" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label="Scan progress">
            <circle cx="55" cy="55" r="46" fill="none" stroke="rgb(var(--border))" strokeWidth="9" />
            <circle cx="55" cy="55" r="46" fill="none" stroke="rgb(var(--brand))" strokeWidth="9" strokeLinecap="round" strokeDasharray={C} strokeDashoffset={C - (C * pct) / 100} transform="rotate(-90 55 55)" />
            <text x="55" y="60" textAnchor="middle" fill="rgb(var(--text-primary))" fontSize="20" fontWeight="600">{pct}%</text>
          </svg>
          <div className="text-muted" aria-live="polite">
            Findings discovered{demo ? " (mock)" : ""}: {findingsTotal}
          </div>
          <div className="text-muted">
            Elapsed {durationLabel} · {terminalState ? terminalState.replace("SCAN_", "").toLowerCase() : "running"}
          </div>
          {terminalState === "SCAN_COMPLETED" && (
            <div className="flex flex-wrap justify-center gap-2">
              <Link className="btn btn-primary" to="/app/findings">View findings</Link>
              {scan && !demo && <Link className="btn" to={`/app/projects/${scan.projectId}/sbom`}>View SBOM</Link>}
              {demo && <Link className="btn" to="/app/policy-gates">Policy gate</Link>}
            </div>
          )}
        </Card>
        <Card>
          <h2 className="mb-2 font-medium">Stages</h2>
          <ol className="space-y-1">
            {stages.map((s) => {
              const isDone = completed.has(s) || (!demo && terminalState === "SCAN_COMPLETED");
              const isCurr = !isDone && s === current;
              return (
                <li key={s} className="flex items-center gap-2 text-[13px]">
                  <span aria-hidden>{isDone ? "✔" : isCurr ? "…" : "○"}</span>
                  <span className={isDone ? "" : "text-muted"}>{s}</span>
                  <span className="sr-only">{isDone ? "completed" : isCurr ? "in progress" : "pending"}</span>
                </li>
              );
            })}
          </ol>
        </Card>
        <Card>
          <h2 className="mb-2 font-medium">
            Live log {demo && <span className="text-[11px] text-info">(Mock scan output)</span>}
          </h2>
          <pre className="mono h-64 overflow-y-auto whitespace-pre-wrap rounded-lg border border-line bg-[rgb(5_13_23)] p-3 text-[#9fe9e0]" aria-live="polite" aria-label="Scan event console">
            {logs.length
              ? logs.map((l) => `${l.t}  ${l.text}`).join("\n")
              : scan?.status && scan.status !== "RUNNING"
                ? `${scan.startedAt.slice(11, 19) || "—"}  Scan status: ${scan.status}${scan.errorMessage ? ` — ${scan.errorMessage}` : ""}`
                : "Waiting for scanner events…"}
          </pre>
        </Card>
      </div>
    </>
  );
}

export function ScansListPage() {
  const q = useScans();
  return (
    <>
      <PageHeader title="Scans" actions={<Link className="btn btn-primary" to="/app/scans/new">New scan</Link>} />
      <DemoBanner>MOCK DATA — demo scan history.</DemoBanner>
      <QueryState q={q} isEmpty={(d) => !d.length} empty={<EmptyState title="No scans executed yet" hint={modeText("Start a demo scan.", "Attach a READY source and run a real security scan.")} />}>
        {(s) => (
          <ResponsiveData
            caption="Scans"
            rows={s}
            rowKey={(r) => r.id}
            cardTitle={(r) => <Link className="text-brand" to={`/app/scans/${r.id}`}>{r.projectName} · {r.id}</Link>}
            columns={[
              { key: "id", header: "Scan", render: (r) => <Link className="text-brand mono" to={`/app/scans/${r.id}`}>{r.id.slice(0, 8)}</Link> },
              { key: "p", header: "Project", render: (r) => r.projectName },
              { key: "s", header: "Status", render: (r) => <StatusBadge status={r.status} /> },
              { key: "t", header: "Started", sort: (r) => r.startedAt, render: (r) => r.startedAt },
              { key: "d", header: "Duration", render: (r) => (typeof r.durationMs === "number" ? `${(r.durationMs / 1000).toFixed(1)}s` : "—") },
              { key: "f", header: "Findings", render: (r) => r.findings },
            ]}
          />
        )}
      </QueryState>
    </>
  );
}
