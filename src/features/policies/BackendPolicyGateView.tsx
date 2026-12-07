import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Clock, FileWarning, RefreshCw, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";
import { useAuth, useProject } from "@/app/providers";
import { Card, MetricCard, PageHeader, QueryState, Tabs, TabPanel, cx } from "@/components/ui";
import { api } from "@/services/adapters";
import type { DeploymentGateDecision, EvaluatedPolicyRule } from "@/types";

const GATE_TABS = ["Latest Gate Result", "Exceptions Queue", "Manual Review Queue", "Decision History"];
const ENVS = ["DEVELOPMENT", "TESTING", "STAGING", "PRODUCTION"];

function decisionStyle(decision: string, validity: string, eligible: boolean): { box: string; title: string; label: string } {
  if (validity !== "VALID") {
    return {
      box: "border-warning/50 bg-warning/10 text-warning",
      title: `${decision} (${validity})`,
      label: "Ineligible — Reevaluation Required",
    };
  }
  if (decision === "PASS" && eligible) {
    return {
      box: "border-success/50 bg-success/10 text-success",
      title: "PASS — Eligible for Deployment",
      label: "All mandatory rules satisfied",
    };
  }
  if (decision === "BLOCK") {
    return {
      box: "border-danger/50 bg-danger/10 text-danger",
      title: "BLOCK — Deployment Prevented",
      label: "Mandatory security policy violation(s) detected",
    };
  }
  return {
    box: "border-warning/50 bg-warning/10 text-warning",
    title: "REVIEW_REQUIRED — Held for Verification",
    label: "Missing evidence or unapproved manual gate control",
  };
}

function outcomeStyle(outcome: string): string {
  switch (outcome) {
    case "SATISFIED": return "border-success/40 bg-success/10 text-success";
    case "VIOLATED": return "border-danger/40 bg-danger/10 text-danger";
    case "UNKNOWN":
    case "EVALUATION_ERROR": return "border-warning/40 bg-warning/10 text-warning";
    default: return "border-line bg-elevated text-muted";
  }
}

export function BackendPolicyGateView() {
  const { projectId } = useProject();
  const { user, can } = useAuth();
  const qc = useQueryClient();
  const canEvaluate = can("scan:start") || can("policy:manage");
  const canDecide = can("policy:manage") || can("remediation:approve");

  const [tab, setTab] = useState("Latest Gate Result");
  const [env, setEnv] = useState("PRODUCTION");
  const [gitCommit, setGitCommit] = useState("");
  const [imageDigest, setImageDigest] = useState("");
  const [latestDecision, setLatestDecision] = useState<DeploymentGateDecision | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Exception request form modal/inline
  const [excRuleCode, setExcRuleCode] = useState("");
  const [excJustification, setExcJustification] = useState("");
  const [excCompensating, setExcCompensating] = useState("");
  const [excDays, setExcDays] = useState(7);

  // Manual review request form
  const [reviewReason, setReviewReason] = useState("");

  const decisionsQ = useQuery({
    queryKey: ["deployment-decisions", projectId],
    queryFn: () => api.policies.decisions!(projectId),
    enabled: !!projectId && !!api.policies.decisions,
  });

  const exceptionsQ = useQuery({
    queryKey: ["policy-exceptions", projectId],
    queryFn: () => api.policies.exceptions!(projectId),
    enabled: !!projectId && !!api.policies.exceptions,
  });

  const reviewsQ = useQuery({
    queryKey: ["policy-reviews", projectId],
    queryFn: () => api.policies.reviews!(projectId),
    enabled: !!projectId && !!api.policies.reviews,
  });

  const activeDecision = latestDecision ?? (decisionsQ.data && decisionsQ.data.length > 0 ? decisionsQ.data[0] : null);

  const refreshAll = () => {
    qc.invalidateQueries({ queryKey: ["deployment-decisions", projectId] });
    qc.invalidateQueries({ queryKey: ["policy-exceptions", projectId] });
    qc.invalidateQueries({ queryKey: ["policy-reviews", projectId] });
    qc.invalidateQueries({ queryKey: ["policy-org-analytics"] });
  };

  const evaluateM = useMutation({
    mutationFn: () =>
      api.policies.evaluateProjectGate!(projectId, {
        environment: env,
        gitCommitSha: gitCommit.trim() || undefined,
        imageDigest: imageDigest.trim() || undefined,
      }),
    onSuccess: (res) => {
      setLatestDecision(res);
      setErrorMsg(null);
      setFeedback(`Evaluated deployment candidate ${res.sourceLabel}: ${res.decision} (validity: ${res.validityStatus}).`);
      refreshAll();
    },
    onError: (e: Error) => {
      setFeedback(null);
      setErrorMsg(e.message || "Failed to evaluate deployment gate.");
    },
  });

  const requestExceptionM = useMutation({
    mutationFn: () =>
      api.policies.requestException!({
        projectId,
        ruleCode: excRuleCode,
        candidateId: activeDecision?.candidateId,
        justification: excJustification,
        compensatingControls: excCompensating || undefined,
        durationDays: excDays,
      }),
    onSuccess: (created) => {
      setErrorMsg(null);
      setFeedback(`Submitted temporary exception request for ${created.ruleCode} (awaiting peer reviewer approval).`);
      setExcRuleCode("");
      setExcJustification("");
      setExcCompensating("");
      setTab("Exceptions Queue");
      refreshAll();
    },
    onError: (e: Error) => setErrorMsg(e.message),
  });

  const decideExceptionM = useMutation({
    mutationFn: ({ id, action }: { id: string; action: "approve" | "reject" | "revoke" }) => {
      if (action === "approve") return api.policies.approveException!(id, "Approved after compensating control review");
      if (action === "reject") return api.policies.rejectException!(id, "Rejected by reviewer");
      return api.policies.revokeException!(id, "Revoked by reviewer");
    },
    onSuccess: (updated) => {
      setErrorMsg(null);
      setFeedback(`Exception ${updated.ruleCode} updated -> ${updated.status}. Reevaluate gate or verify eligibility.`);
      refreshAll();
    },
    onError: (e: Error) => setErrorMsg(e.message),
  });

  const requestReviewM = useMutation({
    mutationFn: () =>
      api.policies.requestReview!({
        projectId,
        candidateId: activeDecision!.candidateId,
        evaluationRunId: activeDecision?.evaluationRunId,
        reason: reviewReason,
        durationHours: 48,
      }),
    onSuccess: () => {
      setErrorMsg(null);
      setFeedback("Submitted candidate-bound manual review request (awaiting second-person reviewer approval).");
      setReviewReason("");
      setTab("Manual Review Queue");
      refreshAll();
    },
    onError: (e: Error) => setErrorMsg(e.message),
  });

  const decideReviewM = useMutation({
    mutationFn: ({ id, action }: { id: string; action: "approve" | "reject" | "revoke" }) => {
      if (action === "approve") return api.policies.approveReview!(id, "Verified evidence & manual control acceptance");
      if (action === "reject") return api.policies.rejectReview!(id, "Manual review rejected");
      return api.policies.revokeReview!(id);
    },
    onSuccess: (updated) => {
      setErrorMsg(null);
      setFeedback(`Manual review request updated -> ${updated.status}.`);
      refreshAll();
    },
    onError: (e: Error) => setErrorMsg(e.message),
  });

  const style = activeDecision
    ? decisionStyle(activeDecision.decision, activeDecision.validityStatus, activeDecision.eligible)
    : null;

  return (
    <div className="space-y-4">
      <PageHeader
        title="Automated Deployment Gate"
        subtitle="Deterministic PASS / BLOCK / REVIEW_REQUIRED enforcement over real scan, intel, DCRS, and security graph evidence"
        actions={
          <div className="flex flex-wrap gap-2">
            <Link className="btn" to="/app/policies">Manage Policies</Link>
            <Link className="btn" to="/app/remediation">Remediation Simulator</Link>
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

      <Card className="space-y-3">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="grid flex-1 gap-2 sm:grid-cols-3">
            <label className="text-[12px] space-y-1">
              <span className="text-muted">Target Environment</span>
              <select className="input w-full" value={env} onChange={(e) => setEnv(e.target.value)} aria-label="Gate environment">
                {ENVS.map((e) => <option key={e} value={e}>{e}</option>)}
              </select>
            </label>
            <label className="text-[12px] space-y-1">
              <span className="text-muted">Git Commit SHA (optional)</span>
              <input className="input w-full" placeholder="Uses scanned source metadata if blank" value={gitCommit} onChange={(e) => setGitCommit(e.target.value)} />
            </label>
            <label className="text-[12px] space-y-1">
              <span className="text-muted">Container Image Digest (optional)</span>
              <input className="input w-full" placeholder="sha256:... (never auto-fabricated)" value={imageDigest} onChange={(e) => setImageDigest(e.target.value)} />
            </label>
          </div>
          <div className="flex gap-2">
            {canEvaluate && (
              <button
                className="btn btn-primary"
                type="button"
                disabled={!projectId || evaluateM.isPending}
                onClick={() => evaluateM.mutate()}
              >
                <ShieldCheck size={15} /> {evaluateM.isPending ? "Evaluating Gate…" : "Evaluate Deployment Gate"}
              </button>
            )}
            <button className="btn" type="button" onClick={refreshAll} aria-label="Refresh gate state">
              <RefreshCw size={14} />
            </button>
          </div>
        </div>
        <p className="text-[11px] text-muted">
          Note: Phase 8 evaluates candidate source revisions and build/manifest artifacts prior to external CI/CD integration. Hypothetical what-if simulations never authorize deployment.
        </p>
      </Card>

      {activeDecision && style && (
        <div className={cx("glass rounded-2xl border p-4 space-y-3", style.box)}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              {activeDecision.decision === "PASS" && activeDecision.validityStatus === "VALID" ? (
                <ShieldCheck size={22} />
              ) : activeDecision.decision === "BLOCK" ? (
                <XCircle size={22} />
              ) : (
                <ShieldAlert size={22} />
              )}
              <div>
                <div className="text-[16px] font-semibold">{style.title}</div>
                <div className="text-[12px] opacity-90">{style.label}</div>
              </div>
            </div>
            <div className="flex flex-wrap gap-2 text-[11px] mono">
              <span className="rounded border border-current px-2 py-0.5">Eligible: {String(activeDecision.eligible)}</span>
              <span className="rounded border border-current px-2 py-0.5">Validity: {activeDecision.validityStatus}</span>
              <span className="rounded border border-current px-2 py-0.5">Evidence: {activeDecision.evidenceStatus}</span>
              <span className="rounded border border-current px-2 py-0.5">Artifact: {activeDecision.artifactType}</span>
            </div>
          </div>

          <p className="text-[13px] text-fg">{activeDecision.explanation}</p>

          {activeDecision.invalidationReason && (
            <div className="rounded-lg border border-warning/40 bg-surface/70 px-3 py-2 text-[12px] text-warning">
              <strong>Invalidated:</strong> {activeDecision.invalidationReason}
            </div>
          )}

          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 text-[12px] text-fg">
            <MetricCard label="Blocking Violations" value={activeDecision.blockingViolationCount} tone={activeDecision.blockingViolationCount > 0 ? "text-danger" : "text-success"} />
            <MetricCard label="Review Conditions" value={activeDecision.reviewRequirementCount} tone={activeDecision.reviewRequirementCount > 0 ? "text-warning" : "text-fg"} />
            <MetricCard label="Unknown Evidence" value={activeDecision.unknownEvidenceCount} tone={activeDecision.unknownEvidenceCount > 0 ? "text-warning" : "text-fg"} />
            <MetricCard label="Advisories / Exceptions" value={`${activeDecision.advisoryCount} / ${activeDecision.appliedExceptionIds.length}`} />
          </div>

          {activeDecision.recommendedActions.length > 0 && (
            <div className="rounded-xl border border-line bg-surface/70 p-3 text-fg space-y-1">
              <div className="flex items-center justify-between text-[13px] font-medium">
                <span>Prioritized Phase 7 Corrective Actions for Blocked Findings</span>
                <Link className="text-[12px] text-brand" to="/app/remediation">Open Remediation Plan</Link>
              </div>
              <ul className="space-y-1 text-[12px] text-muted">
                {activeDecision.recommendedActions.map((a, idx) => <li key={idx}>• {a}</li>)}
              </ul>
            </div>
          )}
        </div>
      )}

      <Tabs tabs={GATE_TABS} value={tab} onChange={setTab} />

      <TabPanel tabs={GATE_TABS} value={tab}>
        {tab === "Latest Gate Result" && (
          <Card className="space-y-4">
            {!activeDecision ? (
              <p className="text-[13px] text-muted">Click "Evaluate Deployment Gate" to inspect rule outcomes for the selected project and environment.</p>
            ) : (
              <>
                <div className="flex flex-wrap justify-between gap-2 text-[12px] text-muted">
                  <span>Source: <strong className="text-fg">{activeDecision.sourceLabel}</strong> ({activeDecision.sourceChecksum?.slice(0, 12) ?? "no checksum"})</span>
                  <span>Valid until: <span className="mono">{activeDecision.validUntil.slice(0, 19).replace("T", " ")} UTC</span></span>
                </div>

                <ul className="space-y-2.5">
                  {activeDecision.evaluatedRules.map((r: EvaluatedPolicyRule) => (
                    <li key={r.id} className="rounded-xl border border-line p-3 space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <span className="mono font-semibold text-[13px]">{r.ruleCode}</span> · {r.ruleName}
                          <div className="text-[11px] text-muted">
                            {r.category} · Mode: {r.enforcementMode} · Observed <span className="mono">{r.observedValue}</span> vs {r.operator} <span className="mono">{r.requiredValue}</span>
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className={cx("rounded border px-2 py-0.5 text-[11px] font-medium", outcomeStyle(r.outcome))}>
                            {r.outcome}
                          </span>
                          {r.exceptionApplied && (
                            <span className="rounded border border-info/40 bg-info/10 px-2 py-0.5 text-[11px] text-info">Exception Applied</span>
                          )}
                          {(r.outcome === "VIOLATED" || r.outcome === "UNKNOWN") && r.exceptionEligible && (
                            <button className="btn px-2 py-0.5 text-[11px]" type="button" onClick={() => setExcRuleCode(r.ruleCode)}>
                              Request Exception
                            </button>
                          )}
                        </div>
                      </div>
                      <p className="text-[12px] text-muted">{r.explanation}</p>
                      {r.evidence.length > 0 && (
                        <ul className="space-y-1 text-[11px] text-muted">
                          {r.evidence.map((ev, i) => (
                            <li key={i} className="rounded bg-elevated/60 px-2 py-1">
                              [{ev.evidenceKind}] {ev.sourceFile ? `${ev.sourceFile}${ev.lineStart ? `:${ev.lineStart}` : ""} — ` : ""}{ev.summary}
                            </li>
                          ))}
                        </ul>
                      )}
                    </li>
                  ))}
                </ul>

                {excRuleCode && (
                  <div className="rounded-xl border border-brand/40 bg-brand/5 p-3 space-y-2">
                    <h3 className="text-[13px] font-medium">Request Temporary Bounded Exception for <span className="mono">{excRuleCode}</span></h3>
                    <div className="grid gap-2 sm:grid-cols-2">
                      <input className="input text-[12px]" placeholder="Justification (min 8 chars)" value={excJustification} onChange={(e) => setExcJustification(e.target.value)} />
                      <input className="input text-[12px]" placeholder="Compensating controls" value={excCompensating} onChange={(e) => setExcCompensating(e.target.value)} />
                      <label className="flex items-center gap-2 text-[12px]">
                        <span className="text-muted">Duration (days, 1–90):</span>
                        <input className="input w-20 text-[12px]" type="number" min={1} max={90} value={excDays} onChange={(e) => setExcDays(Number(e.target.value))} />
                      </label>
                    </div>
                    <div className="flex gap-2">
                      <button className="btn btn-primary px-3 py-1 text-[12px]" type="button" onClick={() => requestExceptionM.mutate()}>
                        Submit Exception Request
                      </button>
                      <button className="btn px-3 py-1 text-[12px]" type="button" onClick={() => setExcRuleCode("")}>Cancel</button>
                    </div>
                  </div>
                )}

                {activeDecision.decision === "REVIEW_REQUIRED" && (
                  <div className="rounded-xl border border-warning/40 bg-warning/5 p-3 space-y-2">
                    <h3 className="text-[13px] font-medium flex items-center gap-1.5"><FileWarning size={14} /> Request Authorized Manual Review Approval</h3>
                    <p className="text-[11px] text-muted">Manual approvals resolve REVIEW_REQUIRED gates only when mandatory BLOCK violations are zero, and require second-person reviewer approval.</p>
                    <div className="flex flex-wrap gap-2">
                      <input className="input flex-1 text-[12px]" placeholder="Verification reason & compensating notes" value={reviewReason} onChange={(e) => setReviewReason(e.target.value)} />
                      <button className="btn btn-primary px-3 py-1 text-[12px]" type="button" disabled={reviewReason.trim().length < 5} onClick={() => requestReviewM.mutate()}>
                        Request Review Approval
                      </button>
                    </div>
                  </div>
                )}
              </>
            )}
          </Card>
        )}

        {tab === "Exceptions Queue" && (
          <QueryState q={exceptionsQ}>
            {(items) => (
              <Card className="space-y-3">
                <h2 className="font-medium">Temporary Policy Exceptions ({items.length})</h2>
                {items.length === 0 ? (
                  <p className="text-[13px] text-muted">No temporary exception requests recorded for this project.</p>
                ) : (
                  <ul className="space-y-2">
                    {items.map((ex) => {
                      const isSelf = user?.email && user.email.toLowerCase() === ex.requestedByEmail.toLowerCase();
                      return (
                        <li key={ex.id} className="rounded-xl border border-line p-3 space-y-1.5 text-[12px]">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div>
                              <span className="mono font-semibold">{ex.ruleCode}</span> · Scope: {ex.scopeLabel} · Requested by {ex.requestedByEmail}
                            </div>
                            <span className="rounded border border-line px-2 py-0.5 text-[11px]">{ex.status}</span>
                          </div>
                          <p className="text-muted">Justification: {ex.justification}</p>
                          {ex.compensatingControls && <p className="text-muted">Compensating Controls: {ex.compensatingControls}</p>}
                          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted">
                            <span className="inline-flex items-center gap-1"><Clock size={12} /> Expires: {ex.expiresAt.slice(0, 19).replace("T", " ")} UTC {ex.currentlyExpired ? "(EXPIRED)" : ""}</span>
                            {canDecide && ex.status === "REQUESTED" && (
                              <div className="flex gap-2">
                                <button
                                  className="btn btn-primary px-2 py-0.5 text-[11px]"
                                  type="button"
                                  disabled={!!isSelf}
                                  title={isSelf ? "Separation of duties blocks self-approval" : "Approve exception"}
                                  onClick={() => decideExceptionM.mutate({ id: ex.id, action: "approve" })}
                                >
                                  Approve
                                </button>
                                <button className="btn px-2 py-0.5 text-[11px]" type="button" onClick={() => decideExceptionM.mutate({ id: ex.id, action: "reject" })}>
                                  Reject
                                </button>
                              </div>
                            )}
                            {canDecide && ex.status === "APPROVED" && (
                              <button className="btn px-2 py-0.5 text-[11px]" type="button" onClick={() => decideExceptionM.mutate({ id: ex.id, action: "revoke" })}>
                                Revoke Exception
                              </button>
                            )}
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </Card>
            )}
          </QueryState>
        )}

        {tab === "Manual Review Queue" && (
          <QueryState q={reviewsQ}>
            {(items) => (
              <Card className="space-y-3">
                <h2 className="font-medium">Candidate-Bound Manual Review Requests ({items.length})</h2>
                {items.length === 0 ? (
                  <p className="text-[13px] text-muted">No manual review requests recorded for this project.</p>
                ) : (
                  <ul className="space-y-2">
                    {items.map((rv) => {
                      const isSelf = user?.email && user.email.toLowerCase() === rv.requestedByEmail.toLowerCase();
                      return (
                        <li key={rv.id} className="rounded-xl border border-line p-3 space-y-1.5 text-[12px]">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div>Candidate <span className="mono">{rv.candidateId.slice(0, 8)}</span> · Requested by {rv.requestedByEmail}</div>
                            <span className="rounded border border-line px-2 py-0.5 text-[11px]">{rv.status}</span>
                          </div>
                          <p className="text-muted">{rv.reason}</p>
                          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted">
                            <span>Expires: {rv.expiresAt.slice(0, 19).replace("T", " ")} UTC</span>
                            {canDecide && rv.status === "PENDING" && (
                              <div className="flex gap-2">
                                <button
                                  className="btn btn-primary px-2 py-0.5 text-[11px]"
                                  type="button"
                                  disabled={!!isSelf}
                                  title={isSelf ? "Separation of duties blocks self-approval" : "Approve manual review"}
                                  onClick={() => decideReviewM.mutate({ id: rv.id, action: "approve" })}
                                >
                                  Approve Review
                                </button>
                                <button className="btn px-2 py-0.5 text-[11px]" type="button" onClick={() => decideReviewM.mutate({ id: rv.id, action: "reject" })}>
                                  Reject
                                </button>
                              </div>
                            )}
                            {canDecide && rv.status === "APPROVED" && (
                              <button className="btn px-2 py-0.5 text-[11px]" type="button" onClick={() => decideReviewM.mutate({ id: rv.id, action: "revoke" })}>
                                Revoke Approval
                              </button>
                            )}
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </Card>
            )}
          </QueryState>
        )}

        {tab === "Decision History" && (
          <QueryState q={decisionsQ}>
            {(items) => (
              <Card className="space-y-3">
                <h2 className="font-medium">Historical Deployment Gate Decisions ({items.length})</h2>
                {items.length === 0 ? (
                  <p className="text-[13px] text-muted">No gate evaluations recorded yet for this project.</p>
                ) : (
                  <ul className="space-y-2 text-[12px]">
                    {items.map((d) => (
                      <li key={d.decisionId} className="rounded-xl border border-line p-3 space-y-1">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <strong className="mono">{d.decision}</strong> · Validity: <span className="mono">{d.validityStatus}</span> · Eligible: <span className="mono">{String(d.eligible)}</span>
                          </div>
                          <span className="mono text-[11px] text-muted">{d.environment} · {d.evaluatedAt.slice(0, 19).replace("T", " ")}</span>
                        </div>
                        <div className="text-muted">Source: {d.sourceLabel} ({d.sourceChecksum?.slice(0, 12) ?? "—"})</div>
                        {d.invalidationReason && <div className="text-warning">Invalidated: {d.invalidationReason}</div>}
                      </li>
                    ))}
                  </ul>
                )}
              </Card>
            )}
          </QueryState>
        )}
      </TabPanel>
    </div>
  );
}
