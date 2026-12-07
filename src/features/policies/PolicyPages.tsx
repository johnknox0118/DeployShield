import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/services/adapters";
import { useAuth, useProject } from "@/app/providers";
import { Card, TabPanel, CheckboxField, DemoBanner, GateBadge, Modal, PageHeader, QueryState, SelectField, SeverityBadge, Tabs, FormField } from "@/components/ui";
import { BackendPoliciesView } from "@/features/policies/BackendPoliciesView";
import { BackendPolicyGateView } from "@/features/policies/BackendPolicyGateView";
import { isDemoMode } from "@/lib/demo/mode";
import type { Environment, Policy } from "@/types";

const ENVS = ["Development", "Testing", "Production"];
export function PoliciesPage() {
  if (!isDemoMode()) {
    return <BackendPoliciesView />;
  }
  return <DemoPoliciesPage />;
}

function DemoPoliciesPage() {
  const q = useQuery({ queryKey: ["policies"], queryFn: () => api.policies.list() }); const { can } = useAuth(); const qc = useQueryClient();
  const [env, setEnv] = useState("Production"); const [edit, setEdit] = useState<Policy>();
  const save = useMutation({ mutationFn: (p: Policy) => api.policies.save(p), onSuccess: () => { qc.invalidateQueries({ queryKey: ["policies"] }); setEdit(undefined); } });
  return (
    <>
      <PageHeader title="Policies" /><DemoBanner>Demo policies — stored in frontend state only.</DemoBanner>
      <Tabs tabs={ENVS} value={env} onChange={setEnv} />
      <TabPanel tabs={ENVS} value={env}><QueryState q={q}>{(ps) => <div className="space-y-2">{ps.filter((p) => p.environment === "All" || p.environment === env).map((p) => (
        <Card key={p.id} className="flex flex-wrap items-center justify-between gap-2"><div><div className="font-medium">{p.name}</div><div className="text-[13px] text-muted">{p.description}</div><div className="mt-1 flex items-center gap-2"><SeverityBadge severity={p.severity} /><span className="text-[12px]">{p.blocking ? "Blocking" : "Non-blocking"}</span><span className="text-[12px] text-muted">{p.enabled ? "Enabled" : "Disabled"}</span></div></div>
          <button className="btn" disabled={!can("policy:manage")} onClick={() => setEdit(p)}>Edit</button></Card>))}
        {!can("policy:manage") && <p className="text-[12px] text-muted">Your role can view policies but not edit them.</p>}</div>}</QueryState></TabPanel>
      <Modal open={!!edit} onClose={() => setEdit(undefined)} title="Edit policy">{edit && <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); save.mutate(edit); }}>
        <FormField id="pn" label="Rule name"><input id="pn" className="input" value={edit.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })} /></FormField>
        <FormField id="pd" label="Description"><input id="pd" className="input" value={edit.description} onChange={(e) => setEdit({ ...edit, description: e.target.value })} /></FormField>
        <SelectField id="ps" label="Severity" value={edit.severity} onChange={(v) => setEdit({ ...edit, severity: v as Policy["severity"] })} options={["CRITICAL", "HIGH", "MEDIUM", "LOW"]} />
        <SelectField id="pe" label="Environment" value={edit.environment} onChange={(v) => setEdit({ ...edit, environment: v as Policy["environment"] })} options={["All", "Development", "Testing", "Production"]} />
        <FormField id="pt" label="Threshold (allowed findings)"><input id="pt" type="number" min={0} className="input" value={edit.threshold} onChange={(e) => setEdit({ ...edit, threshold: Number(e.target.value) })} /></FormField>
        <CheckboxField label="Blocking" checked={edit.blocking} onChange={(b) => setEdit({ ...edit, blocking: b })} /><CheckboxField label="Enabled" checked={edit.enabled} onChange={(b) => setEdit({ ...edit, enabled: b })} />
        <button className="btn btn-primary">Save policy</button></form>}</Modal>
    </>
  );
}
export function PolicyGatePage() {
  if (!isDemoMode()) {
    return <BackendPolicyGateView />;
  }
  return <DemoPolicyGatePage />;
}

function DemoPolicyGatePage() {
  const { projectId, projects } = useProject(); const [env, setEnv] = useState<Environment>("Production");
  const q = useQuery({ queryKey: ["gate", projectId, env], queryFn: () => api.policies.evaluate(projectId, env) });
  return (
    <>
      <PageHeader title="Policy gate" subtitle={`Project: ${projects.find((p) => p.id === projectId)?.name ?? "—"}`} />
      <DemoBanner>Demo evaluation of mock findings — no deployment is actually blocked or allowed.</DemoBanner>
      <div className="mb-3 w-48"><SelectField id="genv" label="Environment" value={env} onChange={(v) => setEnv(v as Environment)} options={["Development", "Testing", "Production"]} /></div>
      <QueryState q={q}>{(g) => <div className="space-y-3">
        <Card><ol className="mb-4 flex flex-wrap items-center gap-1 text-[12px]" aria-label="Deployment pipeline">{["Source", "Scan", "Policy evaluation", g.result === "FAIL" ? "BLOCK" : g.result, "Deployment"].map((x, i, arr) => { const blocked = g.result === "FAIL" && i === 4; const tone = i === 3 ? (g.result === "PASS" ? "border-success text-success" : g.result === "WARN" ? "border-warning text-warning" : "border-danger text-danger") : blocked ? "border-line text-muted line-through" : "border-brand/40 text-brand"; return <li key={x} className="flex items-center gap-1"><span className={`rounded-lg border px-3 py-1.5 ${tone}`}>{blocked && <span className="sr-only">not reached: </span>}{x}</span>{i < arr.length - 1 && <span aria-hidden className="text-muted">→</span>}</li>; })}</ol>
          <div className="flex items-center gap-3"><span className="text-[28px] font-semibold"><GateBadge result={g.result} /></span><div className="text-muted">{g.environment} · {g.latestScan}</div></div>
          <h2 className="mt-3 font-medium">Why</h2><p className="text-[13px]">{g.explanation}</p>
          {g.result === "FAIL" && <div className="mt-3 space-y-2 rounded-lg border border-danger/40 bg-danger/10 p-3">{g.rules.filter((r) => !r.passed && r.blocking).map((r) => <div key={r.policyId}><div className="font-medium">Blocked by: {r.name} <span className="mono text-muted">({r.policyId})</span></div><div className="mono">{r.evidence}</div><div className="text-[12px] text-muted">Environment: {g.environment} · Recommended next action: create a remediation plan for the affected findings, then re-scan.</div></div>)}</div>}
          <div className="mt-3 flex gap-2"><Link className="btn" to="/app/findings">View Findings</Link><Link className="btn btn-primary" to="/app/remediation">Create Remediation Plan</Link></div></Card>
        <Card><h2 className="mb-2 font-medium">Rules evaluated ({g.rules.length}) — {g.rules.filter((r) => r.passed).length} passed, {g.rules.filter((r) => !r.passed).length} failed</h2>
          <ul className="divide-y divide-line">{g.rules.map((r) => <li key={r.policyId} className="py-2"><div className="flex items-center justify-between"><span>{r.passed ? "✔" : "✖"} {r.name}</span><span className="text-[12px] text-muted">{r.passed ? "Passed" : r.blocking ? "Failed — blocking" : "Failed — warning"}</span></div><div className="mono text-muted">{r.evidence}</div></li>)}</ul></Card></div>}</QueryState>
    </>
  );
}
