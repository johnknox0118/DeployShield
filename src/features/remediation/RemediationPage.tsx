import { useState } from "react";
import type { UseQueryResult } from "@tanstack/react-query";
import { useProjectQuery, useProjects } from "@/hooks/useApi";
import { useAuth, useProject } from "@/app/providers";
import { Card, TabPanel, CheckboxField, DemoBanner, PageHeader, QueryState, SeverityBadge, Tabs } from "@/components/ui";
import { BackendRemediationView } from "@/features/remediation/BackendRemediationView";
import type { RemediationAction } from "@/types";
import { isDemoMode, modeText } from "@/lib/demo/mode";

const EFFORT = { Low: 1, Medium: 2, High: 4 };
export function RemediationPage() {
  if (!isDemoMode()) {
    return <BackendRemediationView />;
  }
  return <DemoRemediationPage />;
}

function DemoRemediationPage() {
  const q = useProjectQuery("remediation") as unknown as UseQueryResult<RemediationAction[]>; const projects = useProjects();
  const { projectId } = useProject(); const { can } = useAuth();
  const [tab, setTab] = useState("Prioritized fixes"); const [picked, setPicked] = useState<string[]>([]);
  const base = projects.data?.find((p) => p.id === projectId)?.riskScore ?? 60;
  return (
    <>
      <PageHeader title="Remediation" subtitle="Plan fixes and simulate their effect" />
      <DemoBanner>Demo mode — no files are changed. Frontend-only remediation planning.</DemoBanner>
      <QueryState q={q}>{(all) => {
        const map = { "Prioritized fixes": "prioritized", "Planned fixes": "planned", "Completed fixes": "completed" } as const;
        const shown = all.filter((a) => a.state === map[tab as keyof typeof map]); const sel = all.filter((a) => picked.includes(a.id));
        const delta = sel.reduce((s, a) => s + a.scoreDelta, 0); const effort = sel.reduce((s, a) => s + EFFORT[a.effort], 0); const projected = Math.max(0, base - delta);
        return <div className="grid gap-4 lg:grid-cols-3"><div className="lg:col-span-2">
          <Tabs tabs={Object.keys(map)} value={tab} onChange={setTab} />
          <TabPanel tabs={Object.keys(map)} value={tab} className="space-y-3"><div className="space-y-3">{shown.length ? shown.map((a) => (
            <Card key={a.id}><div className="flex items-start justify-between gap-2"><div><h3 className="font-medium">{a.title}</h3><div className="mt-1 flex items-center gap-2"><SeverityBadge severity={a.severity} /><span className="mono text-muted">{a.findingId}</span></div></div>
              <CheckboxField label="Simulate" checked={picked.includes(a.id)} onChange={(c) => setPicked(c ? [...picked, a.id] : picked.filter((x) => x !== a.id))} /></div>
              <dl className="mt-3 grid grid-cols-[120px_1fr] gap-1 text-[13px]"><dt className="text-muted">Proposed change</dt><dd>{a.recommendation}</dd><dt className="text-muted">Predicted change</dt><dd>−{a.scoreDelta}{isDemoMode() ? " (demo)" : ""}</dd><dt className="text-muted">Affected policy</dt><dd>{a.policy}</dd><dt className="text-muted">Effort</dt><dd>{a.effort}</dd><dt className="text-muted">Verification</dt><dd>{a.verification}</dd></dl>
              {a.state === "prioritized" && <button className="btn mt-3" disabled={!can("remediation:create")}>{modeText("Add to plan (demo)", "Add to plan")}</button>}</Card>)) : <p className="text-muted">No fixes in this list.</p>}</div></TabPanel></div>
          <Card className="h-fit lg:sticky lg:top-0"><h2 className="font-medium">What-if simulator</h2>
            <p role="note" className="mt-1 rounded-md border border-warning/40 bg-warning/10 p-2 text-[12px] text-warning">{modeText("Estimated demo impact — not a real security calculation. Simulation is illustrative in demo mode; risk is not reduced until verified by a rescan.", "Projected values are estimates. Risk is not reduced until verified by a rescan.")}</p>
            <div className="mt-3 space-y-2" role="group" aria-label="Before and after risk"><div><div className="flex justify-between text-[12px]"><span>Current risk</span><span className="mono">{base}</span></div><div className="h-3 rounded bg-elevated"><div className="h-3 rounded bg-sev-high" style={{ width: `${base}%` }} /></div></div>
              <div><div className="flex justify-between text-[12px]"><span>Predicted risk after selected fixes</span><span className="mono text-success">{projected}</span></div><div className="h-3 rounded bg-elevated"><div className="h-3 rounded bg-success transition-[width] duration-300" style={{ width: `${projected}%` }} /></div></div></div>
            <dl className="mt-3 space-y-2"><div className="flex justify-between"><dt>Risk reduction</dt><dd className="mono text-success">▼ {delta}{isDemoMode() ? " (demo)" : ""}</dd></div><div className="flex justify-between"><dt>Selected fixes</dt><dd className="mono">{sel.length}</dd></div><div className="flex justify-between"><dt>Policy changes</dt><dd className="text-right">{[...new Set(sel.map((a) => a.policy))].join(", ") || "—"}</dd></div><div className="flex justify-between"><dt>Estimated effort</dt><dd>{effort} person-days{isDemoMode() ? " (demo)" : ""}</dd></div></dl></Card></div>;
      }}</QueryState>
    </>
  );
}
