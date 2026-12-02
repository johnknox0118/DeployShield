import { Link } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { useDashboard, useProjects, useScans } from "@/hooks/useApi";
import { Card, DataTable, DemoBanner, GateBadge, MetricCard, PageHeader, QueryState, RiskScore, DemoTag } from "@/components/ui";
import { useAuth, useProject } from "@/app/providers";
import { Stagger } from "@/components/motion";
import { useQuery } from "@tanstack/react-query";
import { api } from "@/services/adapters";
import { isDemoMode, modeText } from "@/lib/demo/mode";

const axis = { stroke: "rgb(var(--text-secondary))", fontSize: 12 };
export function DashboardPage() {
  const q = useDashboard(); const projects = useProjects(); const scans = useScans(); const { can } = useAuth(); const { projectId } = useProject();
  const gate = useQuery({ queryKey: ["gate", projectId], queryFn: () => api.policies.evaluate(projectId, "Production") });
  return (
    <>
      <PageHeader title="Security Dashboard" subtitle="Security command center — posture across your projects" actions={<>{can("scan:start") && <Link className="btn btn-primary" to="/app/scans/new">New Scan</Link>}<Link className="btn" to="/app/findings">View Findings</Link><Link className="btn" to="/app/policy-gates">Policy Gate</Link></>} />
      <DemoBanner>DEMO DATA — Illustrative scores and mock findings. No scanner is connected.</DemoBanner>
      <QueryState q={q}>{(d) => (
        <Stagger className="space-y-4">
          {d.regression && <div role="alert" className="rounded-lg border border-warning/40 bg-warning/10 p-3 text-warning">Security regression{isDemoMode() ? " (mock)" : ""}: {d.regression}</div>}
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
            <MetricCard label={modeText("Security posture (illustrative)", "Security posture")} value={d.posture} tone="text-brand" hint={modeText("DEMO DATA · illustrative", "Current posture")} />
            <MetricCard label="◆ Critical" value={d.counts.critical} tone="text-sev-critical" /><MetricCard label="▲ High" value={d.counts.high} tone="text-sev-high" />
            <MetricCard label="● Medium" value={d.counts.medium} tone="text-sev-medium" /><MetricCard label="▼ Low" value={d.counts.low} tone="text-sev-low" />
          </div>
          <div className="grid gap-3 lg:grid-cols-2">
            <Card><h2 className="mb-2 font-medium">Risk trend <DemoTag /></h2><div className="h-56" role="img" aria-label={modeText("Line chart of mock risk trend", "Line chart of risk trend")}><ResponsiveContainer><LineChart data={d.trend}><CartesianGrid stroke="rgb(var(--border))" /><XAxis dataKey="date" {...axis} /><YAxis {...axis} /><Tooltip contentStyle={{ background: "rgb(var(--bg-surface))", border: "1px solid rgb(var(--border))" }} /><Line dataKey="score" stroke="rgb(var(--brand))" strokeWidth={2} /></LineChart></ResponsiveContainer></div></Card>
            <Card><h2 className="mb-2 font-medium">Findings by type <DemoTag /></h2><div className="h-56" role="img" aria-label={modeText("Bar chart of mock findings by type", "Bar chart of findings by type")}><ResponsiveContainer><BarChart data={d.byType}><CartesianGrid stroke="rgb(var(--border))" /><XAxis dataKey="type" {...axis} /><YAxis {...axis} /><Tooltip contentStyle={{ background: "rgb(var(--bg-surface))", border: "1px solid rgb(var(--border))" }} /><Bar dataKey="count" fill="rgb(var(--info))" radius={[6, 6, 0, 0]} /></BarChart></ResponsiveContainer></div></Card>
          </div>
          <div className="grid gap-3 lg:grid-cols-3">
            <Card><h2 className="mb-2 font-medium">Latest policy gate</h2><QueryState q={gate}>{(g) => <><GateBadge result={g.result} /><p className="mt-2 text-[13px] text-muted">{g.explanation}</p></>}</QueryState></Card>
            <Card><h2 className="mb-2 font-medium">Remediation progress</h2><div className="h-2 rounded bg-elevated" role="progressbar" aria-valuenow={d.remediationProgress} aria-valuemin={0} aria-valuemax={100}><div className="h-2 rounded bg-brand" style={{ width: `${d.remediationProgress}%` }} /></div><p className="mt-2 text-muted">{d.remediationProgress}% of planned fixes completed</p></Card>
            <Card><h2 className="mb-2 font-medium">Top risky projects</h2><QueryState q={projects}>{(ps) => <ul className="space-y-1">{[...ps].sort((a, b) => b.riskScore - a.riskScore).slice(0, 3).map((p) => <li key={p.id} className="flex justify-between"><Link className="text-brand" to={`/app/projects/${p.id}/overview`}>{p.name}</Link><RiskScore value={p.riskScore} /></li>)}</ul>}</QueryState></Card>
          </div>
          <Card><h2 className="mb-2 font-medium">Recent scan pipeline <DemoTag text="MOCK DATA" /></h2><ol className="mb-3 flex flex-wrap gap-1 text-[11px]" aria-label="Pipeline stages">{["Intake", "Dependencies", "Vulnerabilities", "Config", "Secrets", "SBOM", "Risk", "Policy"].map((x, i) => <li key={x} className="flex items-center gap-1 rounded-md border border-line px-2 py-0.5 text-muted"><span aria-hidden className="text-success">✔</span>{x}{i < 7 && <span aria-hidden>›</span>}</li>)}</ol><QueryState q={scans}>{(s) => <DataTable caption="Recent scans" rows={s} rowKey={(r) => r.id} pageSize={5} columns={[{ key: "p", header: "Project", render: (r) => r.projectName }, { key: "s", header: "Status", render: (r) => r.status }, { key: "t", header: "Started", render: (r) => r.startedAt }, { key: "f", header: "Findings", render: (r) => r.findings }]} />}</QueryState></Card>
        </Stagger>
      )}</QueryState>
    </>
  );
}
