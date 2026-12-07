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
  const demo = isDemoMode();
  const q = useDashboard(demo);
  const projects = useProjects();
  const scans = useScans();
  const { can } = useAuth();
  const { projectId } = useProject();
  const gate = useQuery({ queryKey: ["gate", projectId], queryFn: () => api.policies.evaluate(projectId, "Production"), enabled: demo && !!projectId });
  const analyticsQ = useQuery({
    queryKey: ["supply-chain-analytics"],
    queryFn: () => (api.analytics ? api.analytics.get() : Promise.reject(new Error("Analytics adapter missing"))),
    enabled: !demo,
  });
  const graphAnalyticsQ = useQuery({
    queryKey: ["security-graph-org-analytics"],
    queryFn: () => api.securityGraph!.orgAnalytics(),
    enabled: !demo && !!api.securityGraph,
  });
  const remAnalyticsQ = useQuery({
    queryKey: ["remediation-org-analytics"],
    queryFn: () => api.remediation.orgAnalytics!(),
    enabled: !demo && !!api.remediation.orgAnalytics,
  });
  const policyAnalyticsQ = useQuery({
    queryKey: ["policy-org-analytics"],
    queryFn: () => api.policies.orgAnalytics!(),
    enabled: !demo && !!api.policies.orgAnalytics,
  });
  const cicdAnalyticsQ = useQuery({
    queryKey: ["cicd-org-analytics"],
    queryFn: () => api.cicd!.analytics(),
    enabled: !demo && !!api.cicd,
  });
  const artifactsSummaryQ = useQuery({
    queryKey: ["artifacts-summary"],
    queryFn: () => api.artifacts!.listAll(),
    enabled: !demo && !!api.artifacts,
  });
  const admissionsSummaryQ = useQuery({
    queryKey: ["admissions-summary"],
    queryFn: () => api.kubernetes!.listAdmissions(),
    enabled: !demo && !!api.kubernetes,
  });

  if (!demo) {
    return (
      <>
        <PageHeader
          title="Security Dashboard"
          subtitle="Live supply-chain telemetry, CVE intelligence coverage, and scan trends from PostgreSQL"
          actions={<>{can("scan:start") && <Link className="btn btn-primary" to="/app/scans/new">New Scan</Link>}<Link className="btn" to="/app/findings">View Findings</Link><Link className="btn" to="/app/history">Compare Scans</Link></>}
        />
        <QueryState q={analyticsQ}>
          {(a) => {
            const sevChart = Object.entries(a.severityDistribution ?? {}).map(([severity, count]) => ({ severity, count }));
            const trendChart = (a.historicalTrends ?? []).map((t) => ({
              label: `${t.projectName} (${t.completedAt.slice(5, 16).replace("T", " ")})`,
              total: t.totalFindings,
              critical: t.critical,
            }));
            return (
              <Stagger className="space-y-4">
                <div className="grid grid-cols-2 gap-3 lg:grid-cols-6">
                  <MetricCard label="Total Findings" value={a.totalFindings} />
                  <MetricCard label="◆ Critical" value={a.severityDistribution?.CRITICAL ?? 0} tone="text-sev-critical" />
                  <MetricCard label="▲ High" value={a.severityDistribution?.HIGH ?? 0} tone="text-sev-high" />
                  <MetricCard label="CISA KEV Listed" value={a.kevListedCount} tone={a.kevListedCount > 0 ? "text-danger" : "text-ink"} hint={`Catalog: ${a.kevCatalogStatus}`} />
                  <MetricCard label="EPSS Coverage" value={`${a.epssCoveragePercent.toFixed(0)}%`} hint={`${a.epssCoveredCount} CVE findings`} />
                  <MetricCard label="SBOM Components" value={a.totalComponents} hint={`${a.vulnerableComponents} vulnerable · ${a.unknownLicenseCount} unknown lic`} />
                </div>

                <div className="grid gap-3 lg:grid-cols-2">
                  <Card>
                    <h2 className="mb-2 font-medium">Severity Distribution</h2>
                    <div className="h-56" role="img" aria-label="Severity distribution bar chart">
                      <ResponsiveContainer>
                        <BarChart data={sevChart}>
                          <CartesianGrid stroke="rgb(var(--border))" />
                          <XAxis dataKey="severity" {...axis} />
                          <YAxis allowDecimals={false} {...axis} />
                          <Tooltip contentStyle={{ background: "rgb(var(--bg-surface))", border: "1px solid rgb(var(--border))" }} />
                          <Bar dataKey="count" fill="rgb(var(--brand))" radius={[6, 6, 0, 0]} />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  </Card>
                  <Card>
                    <h2 className="mb-2 font-medium">Historical Scan Trends</h2>
                    {trendChart.length === 0 ? (
                      <p className="text-[13px] text-muted">Run completed scans to populate historical findings trend points.</p>
                    ) : (
                      <div className="h-56" role="img" aria-label="Historical scan findings chart">
                        <ResponsiveContainer>
                          <LineChart data={trendChart}>
                            <CartesianGrid stroke="rgb(var(--border))" />
                            <XAxis dataKey="label" {...axis} />
                            <YAxis allowDecimals={false} {...axis} />
                            <Tooltip contentStyle={{ background: "rgb(var(--bg-surface))", border: "1px solid rgb(var(--border))" }} />
                            <Line dataKey="total" name="Total Findings" stroke="rgb(var(--brand))" strokeWidth={2} />
                            <Line dataKey="critical" name="Critical" stroke="rgb(var(--danger))" strokeWidth={2} />
                          </LineChart>
                        </ResponsiveContainer>
                      </div>
                    )}
                  </Card>
                </div>

                <div className="grid gap-3 lg:grid-cols-2 xl:grid-cols-5">
                  <Card>
                    <h2 className="mb-2 font-medium">Fix &amp; Dependency Composition</h2>
                    <dl className="grid grid-cols-[150px_1fr] gap-1 text-[13px]">
                      <dt className="text-muted">Fix available</dt><dd className="mono">{a.fixAvailableCount}</dd>
                      <dt className="text-muted">No fix reported</dt><dd className="mono">{a.noFixReportedCount}</dd>
                      <dt className="text-muted">Direct / Transitive</dt><dd className="mono">{a.directDependencies} / {a.transitiveDependencies}</dd>
                      <dt className="text-muted">Unknown dependency</dt><dd className="mono">{a.unknownDependencies}</dd>
                    </dl>
                  </Card>
                  <Card>
                    <h2 className="mb-2 font-medium">Latest Scan Comparison</h2>
                    {a.latestComparison ? (
                      <dl className="grid grid-cols-[150px_1fr] gap-1 text-[13px]">
                        <dt className="text-muted">New / Persistent</dt><dd className="mono">{a.latestComparison.newFindings} / {a.latestComparison.persistentFindings}</dd>
                        <dt className="text-muted">No longer detected</dt><dd className="mono">{a.latestComparison.noLongerDetectedFindings}</dd>
                        <dt className="text-muted">Status</dt><dd>{a.latestComparison.comparisonIncomplete ? "Incomplete diff" : "Complete"}</dd>
                      </dl>
                    ) : (
                      <p className="text-[13px] text-muted">Compare two completed scans on Scan History to compute revision diffs.</p>
                    )}
                  </Card>
                  <Card>
                    <div className="mb-2 flex items-center justify-between">
                      <h2 className="font-medium">Security Graph &amp; Paths</h2>
                      <Link className="text-[12px] text-brand" to="/app/graph">Explore Graph</Link>
                    </div>
                    {graphAnalyticsQ.data && graphAnalyticsQ.data.totalSnapshots > 0 ? (
                      <dl className="grid grid-cols-[160px_1fr] gap-1 text-[13px]">
                        <dt className="text-muted">Nodes / Directed Edges</dt>
                        <dd className="mono">{graphAnalyticsQ.data.totalNodes} / {graphAnalyticsQ.data.totalEdges}</dd>
                        <dt className="text-muted">Potential / High Paths</dt>
                        <dd className="mono">{graphAnalyticsQ.data.potentialPathCount} / {graphAnalyticsQ.data.highPriorityPathCount}</dd>
                        <dt className="text-muted">Completeness</dt>
                        <dd className="mono text-[11px]">{graphAnalyticsQ.data.completenessStatus}</dd>
                        <dt className="text-muted">Highest Priority Path</dt>
                        <dd className="truncate text-[12px]">{graphAnalyticsQ.data.highestPriorityPath?.title ?? "None"}</dd>
                      </dl>
                    ) : (
                      <p className="text-[13px] text-muted">Completed scans automatically generate Phase 6 security relationship graphs and potential paths.</p>
                    )}
                  </Card>
                  <Card>
                    <div className="mb-2 flex items-center justify-between">
                      <h2 className="font-medium">Remediation &amp; Impact</h2>
                      <Link className="text-[12px] text-brand" to="/app/remediation">Open Simulator</Link>
                    </div>
                    {remAnalyticsQ.data && remAnalyticsQ.data.totalActionableRecommendations > 0 ? (
                      <dl className="grid grid-cols-[165px_1fr] gap-1 text-[13px]">
                        <dt className="text-muted">Actionable / Known Fix</dt>
                        <dd className="mono">{remAnalyticsQ.data.totalActionableRecommendations} / {remAnalyticsQ.data.knownFixCount}</dd>
                        <dt className="text-muted">Open Plans / Verified</dt>
                        <dd className="mono">{remAnalyticsQ.data.openPlanCount} / {remAnalyticsQ.data.verifiedCorrectiveActionsCount}</dd>
                        <dt className="text-muted">Projected ΔRisk (Hyp.)</dt>
                        <dd className="mono">{remAnalyticsQ.data.latestProjectedRiskReduction !== undefined ? `-${Number(remAnalyticsQ.data.latestProjectedRiskReduction).toFixed(2)}` : "—"}</dd>
                        <dt className="text-muted">Verified ΔRisk (Rescan)</dt>
                        <dd className="mono text-success">{remAnalyticsQ.data.latestVerifiedRiskReduction !== undefined ? `-${Number(remAnalyticsQ.data.latestVerifiedRiskReduction).toFixed(2)}` : "—"}</dd>
                      </dl>
                    ) : (
                      <p className="text-[13px] text-muted">Run a scan to generate Phase 7 corrective actions, DCRS what-if simulations, and rescan verification.</p>
                    )}
                  </Card>
                  <Card>
                    <div className="mb-2 flex items-center justify-between">
                      <h2 className="font-medium">Deployment Gate &amp; Policy</h2>
                      <Link className="text-[12px] text-brand" to="/app/policy-gates">Open Gate</Link>
                    </div>
                    {policyAnalyticsQ.data ? (
                      <dl className="grid grid-cols-[165px_1fr] gap-1 text-[13px]">
                        <dt className="text-muted">Active Policies / Ver.</dt>
                        <dd className="mono">{policyAnalyticsQ.data.activePolicies} / {policyAnalyticsQ.data.activePolicyVersions}</dd>
                        <dt className="text-muted">PASS / BLOCK / REVIEW</dt>
                        <dd className="mono">{policyAnalyticsQ.data.passCount} / <span className="text-danger">{policyAnalyticsQ.data.blockCount}</span> / <span className="text-warning">{policyAnalyticsQ.data.reviewRequiredCount}</span></dd>
                        <dt className="text-muted">Exceptions (Act / Exp)</dt>
                        <dd className="mono">{policyAnalyticsQ.data.activeExceptions} / {policyAnalyticsQ.data.expiredExceptions}</dd>
                        <dt className="text-muted">Stale Decisions</dt>
                        <dd className="mono">{policyAnalyticsQ.data.staleDecisions}</dd>
                      </dl>
                    ) : (
                      <p className="text-[13px] text-muted">Configure active security policies and run Phase 8 deployment gate evaluations.</p>
                    )}
                  </Card>
                  <Card>
                    <div className="mb-2 flex items-center justify-between">
                      <h2 className="font-medium">CI/CD Automation</h2>
                      <Link className="text-[12px] text-brand" to="/app/cicd">Manage CI/CD</Link>
                    </div>
                    {cicdAnalyticsQ.data ? (
                      <dl className="grid grid-cols-[165px_1fr] gap-1 text-[13px]">
                        <dt className="text-muted">Integrations (Act / Ver)</dt>
                        <dd className="mono">{cicdAnalyticsQ.data.activeIntegrations} / {cicdAnalyticsQ.data.verifiedIntegrations}</dd>
                        <dt className="text-muted">Pipeline Runs / Active</dt>
                        <dd className="mono">{cicdAnalyticsQ.data.totalExecutions} / {cicdAnalyticsQ.data.runningExecutions}</dd>
                        <dt className="text-muted">Allowed / Blocked</dt>
                        <dd className="mono"><span className="text-success">{cicdAnalyticsQ.data.authorizedContinuations}</span> / <span className="text-danger">{cicdAnalyticsQ.data.blockedExecutions}</span></dd>
                        <dt className="text-muted">Review Required / Failed</dt>
                        <dd className="mono">{cicdAnalyticsQ.data.reviewRequiredExecutions} / {cicdAnalyticsQ.data.failedExecutions}</dd>
                      </dl>
                    ) : (
                      <p className="text-[13px] text-muted">Configure CI integrations and scoped tokens for automated source gates.</p>
                    )}
                  </Card>
                  <Card>
                    <h2 className="mb-2 font-medium">Projects Summary</h2>
                    <QueryState q={projects}>
                      {(ps) => (
                        <ul className="space-y-1 text-[13px]">
                          {[...ps].sort((x, y) => (y.critical + y.high) - (x.critical + x.high)).slice(0, 4).map((p) => (
                            <li key={p.id} className="flex justify-between">
                              <Link className="text-brand" to={`/app/projects/${p.id}/overview`}>{p.name}</Link>
                              <span className="mono text-muted">Crit {p.critical} · High {p.high}</span>
                            </li>
                          ))}
                        </ul>
                      )}
                    </QueryState>
                  </Card>
                </div>

                <Card>
                  <div className="mb-2 flex items-center justify-between">
                    <h2 className="font-medium">Container Artifacts & Kubernetes Admission Enforcement</h2>
                    <div className="flex gap-2">
                      <Link className="text-[13px] text-brand" to="/app/artifacts">Artifacts ›</Link>
                      <Link className="text-[13px] text-brand" to="/app/admissions">Admissions ›</Link>
                    </div>
                  </div>
                  <div className="grid gap-3 md:grid-cols-4 text-[13px]">
                    <div className="rounded border border-line p-2.5"><div className="text-muted text-[11px]">Registered Artifacts</div><div className="mt-1 text-lg font-semibold mono">{artifactsSummaryQ.data?.length ?? 0}</div></div>
                    <div className="rounded border border-line p-2.5"><div className="text-muted text-[11px]">Verified SHA-256 Digests</div><div className="mt-1 text-lg font-semibold mono text-success">{(artifactsSummaryQ.data ?? []).filter((a) => a.digestVerificationStatus === "VERIFIED").length}</div></div>
                    <div className="rounded border border-line p-2.5"><div className="text-muted text-[11px]">K8s Admissions Allowed</div><div className="mt-1 text-lg font-semibold mono text-success">{(admissionsSummaryQ.data ?? []).filter((e) => e.allowed).length}</div></div>
                    <div className="rounded border border-line p-2.5"><div className="text-muted text-[11px]">K8s Admissions Blocked</div><div className="mt-1 text-lg font-semibold mono text-danger">{(admissionsSummaryQ.data ?? []).filter((e) => !e.allowed).length}</div></div>
                  </div>
                </Card>

                <Card>
                  <h2 className="mb-2 font-medium">Recent Scans</h2>
                  <QueryState q={scans}>
                    {(s) => (
                      <DataTable
                        caption="Recent scans"
                        rows={s}
                        rowKey={(r) => r.id}
                        pageSize={5}
                        columns={[
                          { key: "p", header: "Project", render: (r) => r.projectName },
                          { key: "s", header: "Status", render: (r) => r.status },
                          { key: "t", header: "Started", render: (r) => r.startedAt.slice(0, 19).replace("T", " ") },
                          { key: "f", header: "Findings", render: (r) => r.findings },
                        ]}
                      />
                    )}
                  </QueryState>
                </Card>
              </Stagger>
            );
          }}
        </QueryState>
      </>
    );
  }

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
