import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Copy, Diff, FlaskConical, Lock, Play, Plus, RefreshCw, ShieldCheck } from "lucide-react";
import { useAuth, useProject } from "@/app/providers";
import { Card, MetricCard, PageHeader, QueryState, Tabs, TabPanel, cx } from "@/components/ui";
import { api } from "@/services/adapters";
import type {
  CreateSecurityPolicyPayload,
  PolicyRuleSpec,
  PolicyTemplateRecord,
  SecurityPolicyRecord,
  SecurityPolicyVersion,
} from "@/types";

const VIEW_TABS = ["Policy Catalog", "Rule Builder", "Templates", "Effective & Precedence", "Dry-Run Simulator", "Analytics"];
const ENVS = ["DEVELOPMENT", "TESTING", "STAGING", "PRODUCTION"];

function statusTone(st: string): string {
  switch (st) {
    case "ACTIVE": return "border-success/40 bg-success/10 text-success";
    case "DRAFT": return "border-info/40 bg-info/10 text-info";
    case "INACTIVE": return "border-warning/40 bg-warning/10 text-warning";
    case "ARCHIVED": return "border-line bg-elevated text-muted";
    default: return "border-line bg-elevated text-muted";
  }
}

export function BackendPoliciesView() {
  const { projectId } = useProject();
  const { can } = useAuth();
  const qc = useQueryClient();
  const canManage = can("policy:manage");
  const canSimulate = can("scan:start") || can("policy:manage");

  const [tab, setTab] = useState("Policy Catalog");
  const [effEnv, setEffEnv] = useState("PRODUCTION");
  const [simEnv, setSimEnv] = useState("PRODUCTION");
  const [selectedPolicyId, setSelectedPolicyId] = useState<string>("");
  const [baseVerId, setBaseVerId] = useState<string>("");
  const [targetVerId, setTargetVerId] = useState<string>("");
  const [compareResult, setCompareResult] = useState<Record<string, unknown> | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Rule builder state
  const [policyKey, setPolicyKey] = useState("org-prod-baseline");
  const [policyName, setPolicyName] = useState("Production Security Baseline");
  const [policyDesc, setPolicyDesc] = useState("Typed production deployment gate baseline using canonical evidence.");
  const [scope, setScope] = useState<"ORGANIZATION" | "ENVIRONMENT" | "PROJECT">("ORGANIZATION");
  const [envScope, setEnvScope] = useState("PRODUCTION");
  const [enforcementMode, setEnforcementMode] = useState<"ENFORCE" | "MONITOR" | "ADVISORY">("ENFORCE");
  const [mandatory, setMandatory] = useState(true);
  const [builderRules, setBuilderRules] = useState<PolicyRuleSpec[]>([
    {
      ruleCode: "PROD-FRESH-01",
      ruleType: "REQUIRE_COMPLETED_SCAN",
      operator: "EQ",
      thresholdValue: true,
      enforcementMode: "ENFORCE",
      missingEvidenceBehavior: "BLOCK",
      exceptionEligible: false,
    },
    {
      ruleCode: "PROD-KEV-01",
      ruleType: "BLOCK_CISA_KEV_VULNERABILITIES",
      operator: "EQ",
      thresholdValue: false,
      enforcementMode: "ENFORCE",
      missingEvidenceBehavior: "REVIEW_REQUIRED",
      exceptionEligible: true,
    },
  ]);

  // Add-rule draft row
  const [newRuleType, setNewRuleType] = useState("BLOCK_CONFIRMED_SECRETS");
  const [newRuleCode, setNewRuleCode] = useState("");
  const [newOp, setNewOp] = useState("EQ");
  const [newThresh, setNewThresh] = useState("false");
  const [newMode, setNewMode] = useState<"ENFORCE" | "MONITOR" | "ADVISORY">("ENFORCE");
  const [newMissing, setNewMissing] = useState<"BLOCK" | "REVIEW_REQUIRED" | "ALLOW_WITH_WARNING">("BLOCK");

  const registryQ = useQuery({
    queryKey: ["policy-rule-registry"],
    queryFn: () => api.policies.ruleRegistry!(),
    enabled: !!api.policies.ruleRegistry,
  });

  const templatesQ = useQuery({
    queryKey: ["policy-templates"],
    queryFn: () => api.policies.templates!(),
    enabled: !!api.policies.templates,
  });

  const policiesQ = useQuery({
    queryKey: ["security-policies"],
    queryFn: () => api.policies.listSecurityPolicies!(),
    enabled: !!api.policies.listSecurityPolicies,
  });

  const effectiveQ = useQuery({
    queryKey: ["effective-policies", projectId, effEnv],
    queryFn: () => api.policies.effectivePolicies!(projectId, effEnv),
    enabled: !!projectId && !!api.policies.effectivePolicies,
  });

  const analyticsQ = useQuery({
    queryKey: ["policy-org-analytics"],
    queryFn: () => api.policies.orgAnalytics!(),
    enabled: !!api.policies.orgAnalytics,
  });

  const selectedRegistryEntry = useMemo(
    () => (registryQ.data ?? []).find((r) => r.ruleType === newRuleType),
    [registryQ.data, newRuleType]
  );

  const selectedPolicy: SecurityPolicyRecord | undefined = useMemo(() => {
    const list = policiesQ.data ?? [];
    return list.find((p) => p.id === selectedPolicyId) ?? list[0];
  }, [policiesQ.data, selectedPolicyId]);

  const invalidateAll = () => {
    qc.invalidateQueries({ queryKey: ["security-policies"] });
    qc.invalidateQueries({ queryKey: ["effective-policies"] });
    qc.invalidateQueries({ queryKey: ["policy-org-analytics"] });
    qc.invalidateQueries({ queryKey: ["deployment-decisions"] });
  };

  const createPolicyM = useMutation({
    mutationFn: (payload: CreateSecurityPolicyPayload) => api.policies.createSecurityPolicy!(payload),
    onSuccess: (created) => {
      setErrorMsg(null);
      setFeedback(`Created draft policy "${created.name}" (${created.policyKey}). Review and activate to enforce.`);
      setSelectedPolicyId(created.id);
      setTab("Policy Catalog");
      invalidateAll();
    },
    onError: (e: Error) => {
      setFeedback(null);
      setErrorMsg(e.message || "Failed to create policy.");
    },
  });

  const activateM = useMutation({
    mutationFn: ({ policyId, versionId }: { policyId: string; versionId?: string }) =>
      api.policies.activatePolicy!(policyId, versionId),
    onSuccess: (p) => {
      setErrorMsg(null);
      setFeedback(`Activated policy "${p.name}" (v${p.activeVersionNumber ?? 1}). Version is now immutable.`);
      invalidateAll();
    },
    onError: (e: Error) => {
      setFeedback(null);
      setErrorMsg(e.message || "Failed to activate policy.");
    },
  });

  const deactivateM = useMutation({
    mutationFn: (policyId: string) => api.policies.deactivateSecurityPolicy!(policyId),
    onSuccess: (p) => {
      setErrorMsg(null);
      setFeedback(`Deactivated policy "${p.name}".`);
      invalidateAll();
    },
    onError: (e: Error) => setErrorMsg(e.message),
  });

  const archiveM = useMutation({
    mutationFn: (policyId: string) => api.policies.archiveSecurityPolicy!(policyId),
    onSuccess: (p) => {
      setErrorMsg(null);
      setFeedback(`Archived policy "${p.name}". Historical evaluations remain preserved.`);
      invalidateAll();
    },
    onError: (e: Error) => setErrorMsg(e.message),
  });

  const restoreM = useMutation({
    mutationFn: ({ policyId, versionId }: { policyId: string; versionId: string }) =>
      api.policies.restoreVersionAsDraft!(policyId, versionId),
    onSuccess: (v: SecurityPolicyVersion) => {
      setErrorMsg(null);
      setFeedback(`Cloned version into editable ${v.versionLabel} DRAFT.`);
      invalidateAll();
    },
    onError: (e: Error) => setErrorMsg(e.message),
  });

  const simM = useMutation({
    mutationFn: () =>
      api.policies.simulate!(projectId, {
        environment: simEnv,
        adHocRules: builderRules,
        baselineVersionId: selectedPolicy?.activeVersionId,
      }),
    onError: (e: Error) => setErrorMsg(e.message || "Simulation failed."),
  });

  const cloneTemplate = (t: PolicyTemplateRecord) => {
    const slug = `${t.templateKey}-${Date.now().toString().slice(-4)}`;
    setPolicyKey(slug);
    setPolicyName(`${t.name} (Draft)`);
    setPolicyDesc(t.description);
    setScope((t.scope as "ORGANIZATION" | "ENVIRONMENT" | "PROJECT") || "ORGANIZATION");
    setEnvScope(t.environmentScope || "PRODUCTION");
    setEnforcementMode((t.enforcementMode as "ENFORCE" | "MONITOR" | "ADVISORY") || "ENFORCE");
    setMandatory(t.mandatory);
    setBuilderRules(t.rules.map((r) => ({ ...r })));
    setTab("Rule Builder");
    setFeedback(`Loaded template "${t.name}" into Rule Builder. Review disclaimer and save as DRAFT.`);
  };

  const addRuleToBuilder = () => {
    const entry = selectedRegistryEntry;
    let parsed: unknown = newThresh.trim();
    if (entry?.valueType === "BOOLEAN") {
      parsed = newThresh.trim().toLowerCase() === "true";
    } else if (entry?.valueType === "INTEGER") {
      parsed = Number.parseInt(newThresh, 10);
      if (Number.isNaN(parsed as number)) {
        setErrorMsg("Threshold must be a valid integer for this rule type.");
        return;
      }
    } else if (entry?.valueType === "DECIMAL") {
      parsed = Number.parseFloat(newThresh);
      if (Number.isNaN(parsed as number)) {
        setErrorMsg("Threshold must be a valid number for this rule type.");
        return;
      }
    } else if (entry?.valueType === "STRING_LIST") {
      parsed = newThresh.split(",").map((s) => s.trim()).filter(Boolean);
    }

    setErrorMsg(null);
    setBuilderRules((prev) => [
      ...prev,
      {
        ruleCode: newRuleCode.trim() || `${entry?.defaultRuleCode ?? "POL"}-${prev.length + 1}`,
        ruleType: newRuleType,
        operator: newOp,
        thresholdValue: parsed,
        enforcementMode: newMode,
        missingEvidenceBehavior: newMissing,
        exceptionEligible: entry?.defaultExceptionEligible ?? true,
      },
    ]);
    setNewRuleCode("");
  };

  const runVersionCompare = async () => {
    if (!selectedPolicy || !baseVerId || !targetVerId || !api.policies.compareVersions) return;
    try {
      const res = await api.policies.compareVersions(selectedPolicy.id, baseVerId, targetVerId);
      setCompareResult(res);
      setErrorMsg(null);
    } catch (e) {
      setErrorMsg((e as Error).message);
    }
  };

  return (
    <div className="space-y-4">
      <PageHeader
        title="Security Policy Engine"
        subtitle="Typed versioned policies, non-weakening precedence, and dry-run simulation against canonical Phase 3–7 evidence"
        actions={
          <div className="flex flex-wrap gap-2">
            <Link className="btn btn-primary" to="/app/policy-gates">Open Deployment Gate</Link>
            <button className="btn" type="button" onClick={invalidateAll}>
              <RefreshCw size={14} /> Refresh
            </button>
          </div>
        }
      />

      {feedback && (
        <div role="status" className="glass-soft flex items-center gap-2 rounded-xl border border-success/40 bg-success/10 px-4 py-2 text-[13px] text-success">
          <CheckCircle2 size={15} /> {feedback}
        </div>
      )}
      {errorMsg && (
        <div role="alert" className="glass-soft flex items-center gap-2 rounded-xl border border-danger/40 bg-danger/10 px-4 py-2 text-[13px] text-danger">
          <AlertTriangle size={15} /> {errorMsg}
        </div>
      )}

      {analyticsQ.data && (
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-6">
          <MetricCard label="Active Policies" value={analyticsQ.data.activePolicies} hint={`${analyticsQ.data.activePolicyVersions} active versions`} />
          <MetricCard label="Evaluations" value={analyticsQ.data.totalEvaluations} />
          <MetricCard label="Gate PASS" value={analyticsQ.data.passCount} tone="text-success" />
          <MetricCard label="Gate BLOCK" value={analyticsQ.data.blockCount} tone="text-danger" />
          <MetricCard label="Review Required" value={analyticsQ.data.reviewRequiredCount} tone="text-warning" />
          <MetricCard label="Stale / Exceptions" value={`${analyticsQ.data.staleDecisions} / ${analyticsQ.data.activeExceptions}`} hint={`${analyticsQ.data.incompleteEvidenceCount} incomplete runs`} />
        </div>
      )}

      <Tabs tabs={VIEW_TABS} value={tab} onChange={setTab} />

      <TabPanel tabs={VIEW_TABS} value={tab}>
        {tab === "Policy Catalog" && (
          <QueryState q={policiesQ}>
            {(policies) => (
              <div className="grid gap-4 lg:grid-cols-[360px_1fr]">
                <Card className="space-y-2">
                  <div className="flex items-center justify-between">
                    <h2 className="font-medium">Organization &amp; Project Policies ({policies.length})</h2>
                    {canManage && (
                      <button className="btn btn-primary px-2 py-1 text-[12px]" type="button" onClick={() => setTab("Rule Builder")}>
                        <Plus size={13} /> New
                      </button>
                    )}
                  </div>
                  {policies.length === 0 ? (
                    <p className="text-[13px] text-muted">No policies configured yet. Clone a template or build a typed policy.</p>
                  ) : (
                    <ul className="space-y-2">
                      {policies.map((p) => (
                        <li key={p.id}>
                          <button
                            type="button"
                            onClick={() => { setSelectedPolicyId(p.id); setCompareResult(null); }}
                            className={cx(
                              "w-full rounded-xl border p-3 text-left transition",
                              selectedPolicy?.id === p.id ? "border-brand bg-brand/10" : "border-line hover:bg-elevated/60"
                            )}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-medium text-[13px] truncate">{p.name}</span>
                              <span className={cx("rounded border px-1.5 py-0.5 text-[11px]", statusTone(p.status))}>{p.status}</span>
                            </div>
                            <div className="mt-1 flex flex-wrap gap-2 text-[11px] text-muted">
                              <span className="mono">{p.policyKey}</span>
                              <span>· {p.scope}</span>
                              <span>· {p.environmentScope}</span>
                              {p.activeVersionNumber && <span>· v{p.activeVersionNumber}.0</span>}
                            </div>
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                </Card>

                <Card className="space-y-4">
                  {selectedPolicy ? (
                    <>
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div>
                          <h2 className="text-[17px] font-semibold">{selectedPolicy.name}</h2>
                          <p className="text-[13px] text-muted">{selectedPolicy.description || "No description"}</p>
                          <div className="mt-1 flex flex-wrap gap-2 text-[12px] text-muted">
                            <span className="mono">Key: {selectedPolicy.policyKey}</span>
                            <span>Scope: {selectedPolicy.scope}</span>
                            <span>Env: {selectedPolicy.environmentScope}</span>
                            <span>Mode: {selectedPolicy.enforcementMode}</span>
                            {selectedPolicy.mandatory && <span className="text-brand font-medium">Mandatory baseline</span>}
                          </div>
                        </div>
                        {canManage && (
                          <div className="flex flex-wrap gap-2">
                            {selectedPolicy.status !== "ACTIVE" && selectedPolicy.status !== "ARCHIVED" && (
                              <button
                                className="btn btn-primary"
                                type="button"
                                disabled={activateM.isPending}
                                onClick={() => activateM.mutate({ policyId: selectedPolicy.id })}
                              >
                                <ShieldCheck size={14} /> Activate Latest Version
                              </button>
                            )}
                            {selectedPolicy.status === "ACTIVE" && (
                              <button className="btn" type="button" onClick={() => deactivateM.mutate(selectedPolicy.id)}>
                                Deactivate
                              </button>
                            )}
                            {selectedPolicy.status !== "ARCHIVED" && (
                              <button className="btn" type="button" onClick={() => archiveM.mutate(selectedPolicy.id)}>
                                Archive
                              </button>
                            )}
                          </div>
                        )}
                      </div>

                      <div className="space-y-3">
                        <h3 className="text-[14px] font-medium">Version History (Activated versions are immutable)</h3>
                        {selectedPolicy.versions.map((v) => (
                          <div key={v.id} className="rounded-xl border border-line bg-elevated/40 p-3 space-y-2">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex items-center gap-2">
                                <span className="mono font-semibold text-[13px]">{v.versionLabel}</span>
                                <span className={cx("rounded border px-1.5 py-0.5 text-[11px]", statusTone(v.status))}>{v.status}</span>
                                {v.status !== "DRAFT" && <span className="inline-flex items-center gap-1 text-[11px] text-muted"><Lock size={11} /> Immutable</span>}
                              </div>
                              <div className="flex flex-wrap gap-2">
                                {canManage && v.status === "DRAFT" && (
                                  <button
                                    className="btn btn-primary px-2 py-1 text-[12px]"
                                    type="button"
                                    onClick={() => activateM.mutate({ policyId: selectedPolicy.id, versionId: v.id })}
                                  >
                                    Activate {v.versionLabel}
                                  </button>
                                )}
                                {canManage && v.status !== "DRAFT" && (
                                  <button
                                    className="btn px-2 py-1 text-[12px]"
                                    type="button"
                                    onClick={() => restoreM.mutate({ policyId: selectedPolicy.id, versionId: v.id })}
                                  >
                                    <Copy size={12} /> Clone as Draft
                                  </button>
                                )}
                              </div>
                            </div>
                            <p className="text-[12px] text-muted">
                              {v.changeDescription} · Checksum <span className="mono">{v.immutableChecksum.slice(0, 16)}…</span>
                            </p>
                            <ul className="space-y-1 text-[12px]">
                              {v.rules.map((r) => (
                                <li key={r.id} className="flex flex-wrap items-center justify-between gap-2 rounded border border-line/60 bg-surface/60 px-2.5 py-1.5">
                                  <div>
                                    <span className="mono font-medium">{r.ruleCode}</span> · {r.name}{" "}
                                    <span className="mono text-brand">{r.operator} {r.thresholdValue}</span>
                                  </div>
                                  <div className="flex gap-1.5 text-[11px] text-muted">
                                    <span>{r.category}</span>
                                    <span>· {r.enforcementMode}</span>
                                    <span>· Missing: {r.missingEvidenceBehavior}</span>
                                    <span>· {r.exceptionEligible ? "Exception eligible" : "Mandatory lock"}</span>
                                  </div>
                                </li>
                              ))}
                            </ul>
                          </div>
                        ))}
                      </div>

                      {selectedPolicy.versions.length >= 2 && (
                        <div className="rounded-xl border border-line p-3 space-y-2">
                          <div className="flex items-center gap-2 text-[13px] font-medium"><Diff size={14} /> Version Comparison</div>
                          <div className="flex flex-wrap items-center gap-2 text-[12px]">
                            <select className="input py-1 text-[12px]" value={baseVerId} onChange={(e) => setBaseVerId(e.target.value)} aria-label="Baseline policy version">
                              <option value="">Baseline version…</option>
                              {selectedPolicy.versions.map((v) => <option key={v.id} value={v.id}>{v.versionLabel} ({v.status})</option>)}
                            </select>
                            <select className="input py-1 text-[12px]" value={targetVerId} onChange={(e) => setTargetVerId(e.target.value)} aria-label="Target policy version">
                              <option value="">Target version…</option>
                              {selectedPolicy.versions.map((v) => <option key={v.id} value={v.id}>{v.versionLabel} ({v.status})</option>)}
                            </select>
                            <button className="btn px-3 py-1 text-[12px]" type="button" onClick={runVersionCompare}>Compare</button>
                          </div>
                          {compareResult && (
                            <pre className="mono overflow-auto rounded bg-elevated p-2 text-[11px]">
                              {JSON.stringify(compareResult, null, 2)}
                            </pre>
                          )}
                        </div>
                      )}
                    </>
                  ) : (
                    <p className="text-[13px] text-muted">Select a security policy to inspect versions and rules.</p>
                  )}
                </Card>
              </div>
            )}
          </QueryState>
        )}

        {tab === "Rule Builder" && (
          <div className="grid gap-4 lg:grid-cols-2">
            <Card className="space-y-3">
              <h2 className="font-medium">Policy Header &amp; Scope</h2>
              <div className="grid gap-3 sm:grid-cols-2">
                <label className="text-[12px] space-y-1">
                  <span className="text-muted">Policy Key</span>
                  <input className="input w-full" value={policyKey} onChange={(e) => setPolicyKey(e.target.value)} />
                </label>
                <label className="text-[12px] space-y-1">
                  <span className="text-muted">Policy Name</span>
                  <input className="input w-full" value={policyName} onChange={(e) => setPolicyName(e.target.value)} />
                </label>
                <label className="text-[12px] space-y-1">
                  <span className="text-muted">Scope</span>
                  <select className="input w-full" value={scope} onChange={(e) => setScope(e.target.value as "ORGANIZATION" | "ENVIRONMENT" | "PROJECT")}>
                    <option value="ORGANIZATION">ORGANIZATION</option>
                    <option value="ENVIRONMENT">ENVIRONMENT</option>
                    <option value="PROJECT">PROJECT</option>
                  </select>
                </label>
                <label className="text-[12px] space-y-1">
                  <span className="text-muted">Environment Scope</span>
                  <select className="input w-full" value={envScope} onChange={(e) => setEnvScope(e.target.value)}>
                    <option value="ALL">ALL</option>
                    {ENVS.map((e) => <option key={e} value={e}>{e}</option>)}
                  </select>
                </label>
                <label className="text-[12px] space-y-1">
                  <span className="text-muted">Enforcement Mode</span>
                  <select className="input w-full" value={enforcementMode} onChange={(e) => setEnforcementMode(e.target.value as "ENFORCE" | "MONITOR" | "ADVISORY")}>
                    <option value="ENFORCE">ENFORCE</option>
                    <option value="MONITOR">MONITOR</option>
                    <option value="ADVISORY">ADVISORY</option>
                  </select>
                </label>
                <label className="flex items-center gap-2 pt-5 text-[12px]">
                  <input type="checkbox" checked={mandatory} onChange={(e) => setMandatory(e.target.checked)} />
                  Mandatory Baseline (cannot be weakened by project rules)
                </label>
              </div>
              <label className="block text-[12px] space-y-1">
                <span className="text-muted">Description</span>
                <textarea className="input w-full" rows={2} value={policyDesc} onChange={(e) => setPolicyDesc(e.target.value)} />
              </label>

              <div className="rounded-xl border border-line p-3 space-y-2">
                <h3 className="text-[13px] font-medium">Add Typed Rule (pr-v1.0 Allowlisted Catalog)</h3>
                <div className="grid gap-2 sm:grid-cols-2">
                  <select
                    className="input text-[12px]"
                    value={newRuleType}
                    onChange={(e) => {
                      const next = e.target.value;
                      setNewRuleType(next);
                      const entry = (registryQ.data ?? []).find((x) => x.ruleType === next);
                      if (entry) {
                        setNewOp(entry.allowedOperators[0] ?? "EQ");
                        setNewThresh(entry.valueType === "BOOLEAN" ? "false" : "0");
                        setNewMissing((entry.defaultMissingEvidenceBehavior as "BLOCK" | "REVIEW_REQUIRED" | "ALLOW_WITH_WARNING") || "REVIEW_REQUIRED");
                      }
                    }}
                    aria-label="Rule Type"
                  >
                    {(registryQ.data ?? []).map((r) => (
                      <option key={r.ruleType} value={r.ruleType}>{r.title} ({r.category})</option>
                    ))}
                  </select>
                  <input className="input text-[12px]" placeholder="Rule code (optional)" value={newRuleCode} onChange={(e) => setNewRuleCode(e.target.value)} />
                  <select className="input text-[12px]" value={newOp} onChange={(e) => setNewOp(e.target.value)} aria-label="Operator">
                    {(selectedRegistryEntry?.allowedOperators ?? ["EQ", "LTE", "GTE"]).map((op) => (
                      <option key={op} value={op}>{op}</option>
                    ))}
                  </select>
                  <input className="input text-[12px]" placeholder="Threshold value" value={newThresh} onChange={(e) => setNewThresh(e.target.value)} />
                  <select className="input text-[12px]" value={newMode} onChange={(e) => setNewMode(e.target.value as "ENFORCE" | "MONITOR" | "ADVISORY")}>
                    <option value="ENFORCE">ENFORCE</option>
                    <option value="MONITOR">MONITOR</option>
                    <option value="ADVISORY">ADVISORY</option>
                  </select>
                  <select className="input text-[12px]" value={newMissing} onChange={(e) => setNewMissing(e.target.value as "BLOCK" | "REVIEW_REQUIRED" | "ALLOW_WITH_WARNING")}>
                    <option value="BLOCK">Missing Evidence -&gt; BLOCK</option>
                    <option value="REVIEW_REQUIRED">Missing Evidence -&gt; REVIEW_REQUIRED</option>
                    <option value="ALLOW_WITH_WARNING">Missing Evidence -&gt; ALLOW_WITH_WARNING</option>
                  </select>
                </div>
                {selectedRegistryEntry && (
                  <p className="text-[11px] text-muted">
                    {selectedRegistryEntry.complianceNote} · Required evidence: {selectedRegistryEntry.requiredEvidence.join(", ")}
                  </p>
                )}
                <button className="btn" type="button" onClick={addRuleToBuilder}>
                  <Plus size={14} /> Add Rule to Draft
                </button>
              </div>
            </Card>

            <Card className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="font-medium">Draft Rules ({builderRules.length})</h2>
                {canManage && (
                  <button
                    className="btn btn-primary"
                    type="button"
                    disabled={createPolicyM.isPending || builderRules.length === 0}
                    onClick={() =>
                      createPolicyM.mutate({
                        policyKey,
                        name: policyName,
                        description: policyDesc,
                        scope,
                        projectId: scope === "PROJECT" ? projectId : undefined,
                        environmentScope: envScope,
                        enforcementMode,
                        mandatory,
                        rules: builderRules,
                      })
                    }
                  >
                    Save as Draft Policy
                  </button>
                )}
              </div>
              {!canManage && (
                <p className="text-[12px] text-warning">Read-only view: Security Analyst or Administrator role required to create/activate policies.</p>
              )}
              <ul className="space-y-2 text-[12px]">
                {builderRules.map((r, idx) => (
                  <li key={`${r.ruleType}-${idx}`} className="flex items-center justify-between rounded-xl border border-line p-2.5">
                    <div>
                      <span className="mono font-medium">{r.ruleCode || r.ruleType}</span> · {r.ruleType}{" "}
                      <span className="mono text-brand">{r.operator} {JSON.stringify(r.thresholdValue)}</span>
                      <div className="text-[11px] text-muted">
                        Mode: {r.enforcementMode} · Missing: {r.missingEvidenceBehavior}
                      </div>
                    </div>
                    <button
                      className="btn px-2 py-1 text-[11px]"
                      type="button"
                      onClick={() => setBuilderRules((prev) => prev.filter((_, i) => i !== idx))}
                    >
                      Remove
                    </button>
                  </li>
                ))}
              </ul>
            </Card>
          </div>
        )}

        {tab === "Templates" && (
          <QueryState q={templatesQ}>
            {(templates) => (
              <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
                {templates.map((t) => (
                  <Card key={t.templateKey} className="flex flex-col justify-between space-y-3">
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <h3 className="font-medium text-[14px]">{t.name}</h3>
                        <span className="rounded border border-line px-1.5 py-0.5 text-[11px]">{t.environmentScope}</span>
                      </div>
                      <p className="text-[12px] text-muted">{t.description}</p>
                      <p className="text-[11px] text-warning">{t.disclaimer}</p>
                      <p className="text-[11px] mono text-muted">{t.rules.length} typed rule(s)</p>
                    </div>
                    <button className="btn btn-primary w-full" type="button" onClick={() => cloneTemplate(t)}>
                      <Copy size={13} /> Customize Template
                    </button>
                  </Card>
                ))}
              </div>
            )}
          </QueryState>
        )}

        {tab === "Effective & Precedence" && (
          <Card className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-medium">Effective Policy Resolution &amp; Non-Weakening Precedence</h2>
              <select className="input py-1 text-[12px]" value={effEnv} onChange={(e) => setEffEnv(e.target.value)} aria-label="Effective policy environment">
                {ENVS.map((e) => <option key={e} value={e}>{e}</option>)}
              </select>
            </div>
            {!projectId ? (
              <p className="text-[13px] text-muted">Select a project in the header to resolve its effective organization and project policy stack.</p>
            ) : (
              <QueryState q={effectiveQ}>
                {(eff) => (
                  <div className="space-y-3">
                    <div className="flex flex-wrap gap-2 text-[12px] text-muted">
                      <span>Environment: <strong className="text-fg">{eff.environment}</strong></span>
                      <span>· Active Policies: <strong className="text-fg">{eff.activePolicyCount}</strong></span>
                      <span>· Effective Rules: <strong className="text-fg">{eff.totalEffectiveRules}</strong></span>
                    </div>
                    <ul className="space-y-1 text-[12px] text-muted">
                      {eff.precedenceNotes.map((n, i) => <li key={i}>• {n}</li>)}
                    </ul>
                    {eff.conflictsDetected.length > 0 && (
                      <div className="rounded-xl border border-warning/40 bg-warning/10 p-3 space-y-1 text-[12px]">
                        <div className="font-medium text-warning">Precedence Conflicts Resolved ({eff.conflictsDetected.length})</div>
                        {eff.conflictsDetected.map((c, idx) => (
                          <div key={idx}>• <span className="mono">{c.ruleType}</span> ({c.resolution}): {c.message}</div>
                        ))}
                      </div>
                    )}
                    <div className="space-y-1.5">
                      {eff.effectiveRules.map((r) => (
                        <div key={r.id} className="flex flex-wrap justify-between gap-2 rounded-lg border border-line p-2 text-[12px]">
                          <div>
                            <span className="mono font-medium">{r.ruleCode}</span> · {r.name}{" "}
                            <span className="mono text-brand">{r.operator} {r.thresholdValue}</span>
                          </div>
                          <span className="text-muted">{r.category} · {r.enforcementMode} · {r.evaluationScope}</span>
                        </div>
                      ))}
                      {eff.effectiveRules.length === 0 && (
                        <p className="text-[13px] text-warning">No active rules currently match {eff.environment}. Automated gate evaluations will return REVIEW_REQUIRED until active policy coverage exists.</p>
                      )}
                    </div>
                  </div>
                )}
              </QueryState>
            )}
          </Card>
        )}

        {tab === "Dry-Run Simulator" && (
          <Card className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="font-medium flex items-center gap-1.5"><FlaskConical size={16} /> Isolated Draft Policy Simulation (Dry Run)</h2>
                <p className="text-[12px] text-muted">Tests your Rule Builder draft rules against real latest scan evidence. Never creates an authoritative PASS decision or activates policies.</p>
              </div>
              <div className="flex items-center gap-2">
                <select className="input py-1 text-[12px]" value={simEnv} onChange={(e) => setSimEnv(e.target.value)} aria-label="Simulation environment">
                  {ENVS.map((e) => <option key={e} value={e}>{e}</option>)}
                </select>
                {canSimulate && (
                  <button className="btn btn-primary" type="button" disabled={!projectId || simM.isPending} onClick={() => simM.mutate()}>
                    <Play size={14} /> Run Dry-Run Simulation
                  </button>
                )}
              </div>
            </div>
            {simM.data && (
              <div className="space-y-3 rounded-xl border border-line p-3">
                <div className="flex flex-wrap items-center gap-3 text-[13px]">
                  <span>Simulated Outcome: <strong className="mono">{simM.data.simulatedDecision}</strong></span>
                  {simM.data.baselineDecision && <span>Baseline Active Decision: <strong className="mono">{simM.data.baselineDecision}</strong></span>}
                  <span className="rounded border border-info/40 bg-info/10 px-2 py-0.5 text-[11px] text-info">Non-Authoritative Dry Run</span>
                </div>
                <p className="text-[12px] text-muted">{simM.data.limitations}</p>
                <div className="grid grid-cols-3 gap-2 text-[12px]">
                  <div className="rounded border border-line p-2">Satisfied: <strong>{simM.data.satisfiedCount}</strong></div>
                  <div className="rounded border border-line p-2 text-danger">Violated: <strong>{simM.data.violatedCount}</strong></div>
                  <div className="rounded border border-line p-2 text-warning">Unknown: <strong>{simM.data.unknownCount}</strong></div>
                </div>
                <ul className="space-y-1 text-[12px]">
                  {simM.data.ruleComparisons.map((rc, i) => (
                    <li key={i} className="rounded border border-line/60 px-2.5 py-1.5">
                      <span className="mono font-medium">{String(rc.ruleCode)}</span>: <strong>{String(rc.outcome)}</strong> — {String(rc.explanation)}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </Card>
        )}

        {tab === "Analytics" && (
          <QueryState q={analyticsQ}>
            {(a) => (
              <div className="grid gap-3 md:grid-cols-2">
                <Card className="space-y-2">
                  <h2 className="font-medium">Violations by Rule Category</h2>
                  {Object.keys(a.violationsByCategory).length === 0 ? (
                    <p className="text-[13px] text-muted">No policy violations recorded yet.</p>
                  ) : (
                    <dl className="grid grid-cols-[160px_1fr] gap-1 text-[13px]">
                      {Object.entries(a.violationsByCategory).map(([cat, count]) => (
                        <div key={cat} className="contents">
                          <dt className="text-muted">{cat}</dt>
                          <dd className="mono">{count}</dd>
                        </div>
                      ))}
                    </dl>
                  )}
                </Card>
                <Card className="space-y-2">
                  <h2 className="font-medium">Top Triggered / Violated Rules</h2>
                  {a.topViolatedRules.length === 0 ? (
                    <p className="text-[13px] text-muted">No triggered violation rules yet.</p>
                  ) : (
                    <ul className="space-y-1 text-[13px]">
                      {a.topViolatedRules.map((item, idx) => (
                        <li key={idx} className="flex justify-between">
                          <span className="mono">{String(item.ruleCode)}</span>
                          <span className="mono font-medium">{String(item.violations)}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </Card>
              </div>
            )}
          </QueryState>
        )}
      </TabPanel>
    </div>
  );
}
