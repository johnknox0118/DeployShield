import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "@/services/adapters";
import { useAuth } from "@/app/providers";
import {
  Card,
  DataTable,
  EmptyState,
  FormField,
  MetricCard,
  PageHeader,
  QueryState,
  SearchInput,
  SelectField,
  Tabs,
  TabPanel,
} from "@/components/ui";
import type {
  CiIntegrationRecord,
  CiPipelineExecution,
  CiProviderType,
  GeneratedCiCredentialResponse,
} from "@/types";

const createIntegrationSchema = z.object({
  projectId: z.string().min(1, "Select a target project."),
  integrationName: z.string().trim().min(3, "Integration name must be at least 3 characters.").max(120),
  providerType: z.enum(["GITHUB_ACTIONS", "GITLAB_CI", "JENKINS", "GENERIC_CI"]),
  repositoryUrl: z.string().trim().url("Valid repository URL required (https://...)."),
  allowedGitRefsText: z.string().trim().min(1, "At least one allowed Git ref is required."),
  allowedEnvironmentsText: z.string().trim().min(1, "Select at least one environment."),
});

type CreateIntegrationFormValues = z.infer<typeof createIntegrationSchema>;

const credentialSchema = z.object({
  label: z.string().trim().min(3, "Label must be 3-120 characters.").max(120),
  expiresInDays: z.number().int().min(1).max(365),
});

type CredentialFormValues = z.infer<typeof credentialSchema>;

const MAIN_TABS = ["Overview", "Integrations", "Pipeline Runs", "Setup Templates"];
const TEMPLATE_TABS = ["GitHub Actions (First-Class)", "GitLab CI (TEMPLATE_AVAILABLE)", "Jenkins (TEMPLATE_AVAILABLE)"];

const GH_WORKFLOW_SNIPPET = `# First-Class GitHub Actions Reusable Workflow Reference (.github/workflows/ci-gate.yml)
name: DeployShield Source Gate
on:
  push:
    branches: ["main", "release/*"]
permissions:
  contents: read
jobs:
  deployshield-source-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "24"
      - name: Enforce DeployShield Source Gate (SOURCE_STAGE_ONLY)
        env:
          DEPLOYSHIELD_MACHINE_TOKEN: \${{ secrets.DEPLOYSHIELD_MACHINE_TOKEN }}
          DS_BASE_URL: \${{ vars.DEPLOYSHIELD_BASE_URL }}
          DS_REPO: \${{ github.repository }}
          DS_REF: \${{ github.ref }}
          DS_SHA: \${{ github.sha }}
        run: |
          node ./integrations/ci-client/deployshield-gate.mjs \\
            --base-url "$DS_BASE_URL" \\
            --repository "$DS_REPO" \\
            --git-ref "$DS_REF" \\
            --commit-sha "$DS_SHA" \\
            --environment Production`;

const GITLAB_SNIPPET = `# TEMPLATE_AVAILABLE — .gitlab-ci.yml (uses shared deployshield-gate.mjs client)
deployshield_source_gate:
  stage: test
  image: node:24-alpine
  script:
    - node ./integrations/ci-client/deployshield-gate.mjs --base-url "$DEPLOYSHIELD_BASE_URL" --repository "$CI_PROJECT_PATH" --git-ref "$CI_COMMIT_REF_NAME" --commit-sha "$CI_COMMIT_SHA" --environment Production`;

const JENKINS_SNIPPET = `// TEMPLATE_AVAILABLE — Jenkinsfile (uses Secret text credential 'deployshield-machine-token')
stage('DeployShield Source Gate') {
  steps {
    withCredentials([string(credentialsId: 'deployshield-machine-token', variable: 'DEPLOYSHIELD_MACHINE_TOKEN')]) {
      sh 'node ./integrations/ci-client/deployshield-gate.mjs --base-url "$DEPLOYSHIELD_BASE_URL" --repository "$DS_CANONICAL_REPO" --git-ref "$GIT_BRANCH" --commit-sha "$GIT_COMMIT" --environment Production'
    }
  }
}`;

function badgeTone(val: string | undefined) {
  if (!val) return "border-line text-muted";
  if (val === "ACTIVE" || val === "VERIFIED" || val === "VERIFIED_COMMIT" || val === "PASS" || val === "COMPLETED" || val === "PROCESSED") {
    return "border-success/40 bg-success/10 text-success";
  }
  if (val === "REVIEW_REQUIRED" || val === "PENDING" || val === "DISABLED" || val === "NOT_TESTED") {
    return "border-warning/40 bg-warning/10 text-warning";
  }
  return "border-danger/40 bg-danger/10 text-danger";
}

export function BackendCicdView() {
  const { can } = useAuth();
  const canManage = can("policy:manage") || can("admin:view");
  const qc = useQueryClient();
  const [feedback, setFeedback] = useState<{ kind: "success" | "error"; text: string } | null>(null);

  const [activeTab, setActiveTab] = useState("Overview");
  const [templateTab, setTemplateTab] = useState(TEMPLATE_TABS[0]);
  const [selectedIntegrationId, setSelectedIntegrationId] = useState<string>("");
  const [selectedExecId, setSelectedExecId] = useState<string>("");
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [oneTimeSecret, setOneTimeSecret] = useState<GeneratedCiCredentialResponse | null>(null);
  const [webhookSecretInput, setWebhookSecretInput] = useState("");
  const [execSearch, setExecSearch] = useState("");
  const [execOutcomeFilter, setExecOutcomeFilter] = useState("All");

  const projectsQ = useQuery({ queryKey: ["projects"], queryFn: () => api.projects.list() });
  const integrationsQ = useQuery({
    queryKey: ["cicd-integrations"],
    queryFn: () => api.cicd!.listIntegrations(),
  });
  const analyticsQ = useQuery({
    queryKey: ["cicd-analytics"],
    queryFn: () => api.cicd!.analytics(),
    refetchInterval: 8000,
  });
  const executionsQ = useQuery({
    queryKey: ["cicd-executions"],
    queryFn: () => api.cicd!.listExecutions(),
    refetchInterval: (q) =>
      q.state.data?.some((e) => !["COMPLETED", "FAILED", "CANCELLED", "TIMED_OUT"].includes(e.status)) ? 2500 : false,
  });

  const selectedIntegration: CiIntegrationRecord | undefined = integrationsQ.data?.find(
    (i) => i.id === selectedIntegrationId
  );

  const deliveriesQ = useQuery({
    queryKey: ["cicd-deliveries", selectedIntegrationId],
    queryFn: () => api.cicd!.listWebhookDeliveries(selectedIntegrationId),
    enabled: Boolean(selectedIntegrationId),
  });

  const execDetailQ = useQuery({
    queryKey: ["cicd-execution-detail", selectedExecId],
    queryFn: () => api.cicd!.getExecution(selectedExecId),
    enabled: Boolean(selectedExecId),
  });

  const createForm = useForm<CreateIntegrationFormValues>({
    resolver: zodResolver(createIntegrationSchema),
    defaultValues: {
      projectId: "",
      integrationName: "",
      providerType: "GITHUB_ACTIONS",
      repositoryUrl: "",
      allowedGitRefsText: "refs/heads/main, refs/heads/release/*",
      allowedEnvironmentsText: "Production, Testing",
    },
  });

  const credForm = useForm<CredentialFormValues>({
    resolver: zodResolver(credentialSchema),
    defaultValues: { label: "GitHub Actions Token", expiresInDays: 90 },
  });

  const refreshAll = () => {
    qc.invalidateQueries({ queryKey: ["cicd-integrations"] });
    qc.invalidateQueries({ queryKey: ["cicd-analytics"] });
    qc.invalidateQueries({ queryKey: ["cicd-executions"] });
    if (selectedIntegrationId) qc.invalidateQueries({ queryKey: ["cicd-deliveries", selectedIntegrationId] });
    if (selectedExecId) qc.invalidateQueries({ queryKey: ["cicd-execution-detail", selectedExecId] });
  };

  const createMut = useMutation({
    mutationFn: (vals: CreateIntegrationFormValues) =>
      api.cicd!.createIntegration({
        projectId: vals.projectId,
        integrationName: vals.integrationName,
        providerType: vals.providerType as CiProviderType,
        repositoryUrl: vals.repositoryUrl,
        allowedGitRefs: vals.allowedGitRefsText.split(",").map((s) => s.trim()).filter(Boolean),
        allowedEnvironments: vals.allowedEnvironmentsText.split(",").map((s) => s.trim()).filter(Boolean),
      }),
    onSuccess: (created) => {
      setFeedback({ kind: "success", text: `CI integration '${created.integrationName}' created.` });
      setShowCreateForm(false);
      createForm.reset();
      setSelectedIntegrationId(created.id);
      refreshAll();
    },
    onError: (err) => setFeedback({ kind: "error", text: err instanceof Error ? err.message : "Failed to create integration" }),
  });

  const toggleStatusMut = useMutation({
    mutationFn: ({ id, enable }: { id: string; enable: boolean }) =>
      enable ? api.cicd!.enableIntegration(id) : api.cicd!.disableIntegration(id),
    onSuccess: () => {
      setFeedback({ kind: "success", text: "Integration status updated." });
      refreshAll();
    },
    onError: (err) => setFeedback({ kind: "error", text: err instanceof Error ? err.message : "Failed to update status" }),
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => api.cicd!.deleteIntegration(id),
    onSuccess: () => {
      setFeedback({ kind: "success", text: "CI integration deleted." });
      setSelectedIntegrationId("");
      setOneTimeSecret(null);
      refreshAll();
    },
    onError: (err) => setFeedback({ kind: "error", text: err instanceof Error ? err.message : "Cannot delete integration" }),
  });

  const createCredMut = useMutation({
    mutationFn: (vals: CredentialFormValues) =>
      api.cicd!.createCredential(selectedIntegrationId, {
        label: vals.label,
        expiresInDays: vals.expiresInDays,
        scopes: ["pipeline:trigger", "pipeline:read", "gate:read"],
      }),
    onSuccess: (res) => {
      setOneTimeSecret(res);
      credForm.reset({ label: "GitHub Actions Token", expiresInDays: 90 });
      setFeedback({ kind: "success", text: "Scoped machine token generated (copy now — shown once)." });
      refreshAll();
    },
    onError: (err) => setFeedback({ kind: "error", text: err instanceof Error ? err.message : "Failed to issue credential" }),
  });

  const rotateCredMut = useMutation({
    mutationFn: ({ intId, credId }: { intId: string; credId: string }) =>
      api.cicd!.rotateCredential(intId, credId),
    onSuccess: (res) => {
      setOneTimeSecret(res);
      setFeedback({ kind: "success", text: "Credential rotated — prior token immediately revoked." });
      refreshAll();
    },
    onError: (err) => setFeedback({ kind: "error", text: err instanceof Error ? err.message : "Rotation failed" }),
  });

  const revokeCredMut = useMutation({
    mutationFn: ({ intId, credId }: { intId: string; credId: string }) =>
      api.cicd!.revokeCredential(intId, credId),
    onSuccess: () => {
      setFeedback({ kind: "success", text: "Machine credential revoked." });
      refreshAll();
    },
    onError: (err) => setFeedback({ kind: "error", text: err instanceof Error ? err.message : "Revoke failed" }),
  });

  const webhookMut = useMutation({
    mutationFn: () => api.cicd!.configureWebhookSecret(selectedIntegrationId, webhookSecretInput),
    onSuccess: () => {
      setWebhookSecretInput("");
      setFeedback({ kind: "success", text: "Webhook HMAC secret encrypted and saved." });
      refreshAll();
    },
    onError: (err) => setFeedback({ kind: "error", text: err instanceof Error ? err.message : "Failed to save secret" }),
  });

  const cancelExecMut = useMutation({
    mutationFn: (execId: string) => api.cicd!.cancelExecution(execId),
    onSuccess: () => {
      setFeedback({ kind: "success", text: "Cancellation submitted." });
      refreshAll();
    },
  });

  const filteredExecutions = (executionsQ.data ?? []).filter((e) => {
    const q = execSearch.trim().toLowerCase();
    const matchesSearch =
      !q ||
      e.repositoryIdentity.toLowerCase().includes(q) ||
      e.commitSha.toLowerCase().includes(q) ||
      e.gitRef.toLowerCase().includes(q) ||
      e.projectName.toLowerCase().includes(q);
    const matchesOutcome =
      execOutcomeFilter === "All" ||
      e.gateDecision === execOutcomeFilter ||
      e.status === execOutcomeFilter;
    return matchesSearch && matchesOutcome;
  });

  return (
    <>
      <PageHeader
        title="CI/CD Automation & Source Gate"
        subtitle="Connect repositories cleanly with scoped machine tokens, HMAC-verified webhooks, and fail-closed SOURCE_STAGE_ONLY policy gates"
        actions={
          canManage ? (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => {
                setActiveTab("Integrations");
                setShowCreateForm((v) => !v);
              }}
            >
              {showCreateForm ? "Close Form" : "New CI Integration"}
            </button>
          ) : undefined
        }
      />

      <div className="mb-3 rounded-lg border border-brand/30 bg-brand/5 px-3 py-2 text-[12px] text-ink">
        <strong>Enforcement Scope Notice:</strong> Phase 9 enforces source-stage security checks (
        <span className="mono">authorizationScope=SOURCE_STAGE_ONLY</span>). Container image signing, digest attestation, and Kubernetes admission enforcement belong to Phase 10.
      </div>

      {feedback && (
        <div
          role={feedback.kind === "error" ? "alert" : "status"}
          className={`mb-3 flex items-center justify-between rounded-lg border px-3 py-2 text-[13px] ${
            feedback.kind === "error"
              ? "border-danger/40 bg-danger/10 text-danger"
              : "border-success/40 bg-success/10 text-success"
          }`}
        >
          <span>{feedback.text}</span>
          <button type="button" className="btn h-6 text-[11px]" onClick={() => setFeedback(null)}>Dismiss</button>
        </div>
      )}

      <Tabs tabs={MAIN_TABS} value={activeTab} onChange={setActiveTab} />

      <TabPanel tabs={MAIN_TABS} value={activeTab} className="space-y-4">
        {activeTab === "Overview" && (
          <QueryState q={analyticsQ}>
            {(a) => {
              const decisionData = Object.entries(a.outcomesByDecision ?? {}).map(([decision, count]) => ({
                decision,
                count,
              }));
              const envData = Object.entries(a.executionsByEnvironment ?? {}).map(([environment, count]) => ({
                environment,
                count,
              }));
              return (
                <div className="space-y-4">
                  <div className="grid grid-cols-2 gap-3 lg:grid-cols-6">
                    <MetricCard label="Integrations" value={a.totalIntegrations} hint={`${a.activeIntegrations} active`} />
                    <MetricCard label="Verified Connectivity" value={a.verifiedIntegrations} />
                    <MetricCard label="Pipeline Runs" value={a.totalExecutions} hint={`${a.runningExecutions} active`} />
                    <MetricCard label="Authorized (SOURCE_STAGE)" value={a.authorizedContinuations} tone="text-success" />
                    <MetricCard label="Blocked by Gate" value={a.blockedExecutions} tone="text-danger" />
                    <MetricCard label="Review Required" value={a.reviewRequiredExecutions} tone="text-warning" />
                  </div>

                  <div className="grid gap-3 lg:grid-cols-2">
                    <Card>
                      <h2 className="mb-2 font-medium">Gate Decision Outcomes</h2>
                      {decisionData.length === 0 ? (
                        <p className="text-[13px] text-muted">Trigger a CI pipeline execution to record real gate outcomes.</p>
                      ) : (
                        <div className="h-52" role="img" aria-label="CI/CD gate decision outcomes chart">
                          <ResponsiveContainer>
                            <BarChart data={decisionData}>
                              <CartesianGrid stroke="rgb(var(--border))" />
                              <XAxis dataKey="decision" stroke="rgb(var(--text-secondary))" fontSize={12} />
                              <YAxis allowDecimals={false} stroke="rgb(var(--text-secondary))" fontSize={12} />
                              <Tooltip contentStyle={{ background: "rgb(var(--bg-surface))", border: "1px solid rgb(var(--border))" }} />
                              <Bar dataKey="count" fill="rgb(var(--brand))" radius={[6, 6, 0, 0]} />
                            </BarChart>
                          </ResponsiveContainer>
                        </div>
                      )}
                    </Card>

                    <Card>
                      <h2 className="mb-2 font-medium">Executions by Environment</h2>
                      {envData.length === 0 ? (
                        <p className="text-[13px] text-muted">No CI pipeline runs executed yet.</p>
                      ) : (
                        <div className="h-52" role="img" aria-label="CI/CD executions by environment chart">
                          <ResponsiveContainer>
                            <BarChart data={envData}>
                              <CartesianGrid stroke="rgb(var(--border))" />
                              <XAxis dataKey="environment" stroke="rgb(var(--text-secondary))" fontSize={12} />
                              <YAxis allowDecimals={false} stroke="rgb(var(--text-secondary))" fontSize={12} />
                              <Tooltip contentStyle={{ background: "rgb(var(--bg-surface))", border: "1px solid rgb(var(--border))" }} />
                              <Bar dataKey="count" fill="rgb(var(--info))" radius={[6, 6, 0, 0]} />
                            </BarChart>
                          </ResponsiveContainer>
                        </div>
                      )}
                    </Card>
                  </div>
                </div>
              );
            }}
          </QueryState>
        )}

        {activeTab === "Integrations" && (
          <div className="space-y-4">
            {showCreateForm && canManage && (
              <Card>
                <h2 className="mb-3 font-medium">Connect New CI Integration</h2>
                <form className="grid gap-3 md:grid-cols-2" onSubmit={createForm.handleSubmit((vals) => createMut.mutate(vals))}>
                  <FormField id="ci-proj" label="Target Project" error={createForm.formState.errors.projectId?.message}>
                    <select id="ci-proj" className="input w-full" {...createForm.register("projectId")}>
                      <option value="">Select project...</option>
                      {(projectsQ.data ?? []).map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name} ({p.environment})
                        </option>
                      ))}
                    </select>
                  </FormField>

                  <FormField id="ci-name" label="Integration Name" error={createForm.formState.errors.integrationName?.message}>
                    <input id="ci-name" className="input w-full" placeholder="github-prod-gate" {...createForm.register("integrationName")} />
                  </FormField>

                  <FormField id="ci-provider" label="CI Provider" error={createForm.formState.errors.providerType?.message}>
                    <select id="ci-provider" className="input w-full" {...createForm.register("providerType")}>
                      <option value="GITHUB_ACTIONS">GitHub Actions (First-Class)</option>
                      <option value="GITLAB_CI">GitLab CI (Template + Machine API)</option>
                      <option value="JENKINS">Jenkins (Template + Machine API)</option>
                      <option value="GENERIC_CI">Generic CI / CLI Client</option>
                    </select>
                  </FormField>

                  <FormField id="ci-url" label="Canonical Repository HTTPS URL" error={createForm.formState.errors.repositoryUrl?.message}>
                    <input id="ci-url" className="input w-full" placeholder="https://github.com/org/service" {...createForm.register("repositoryUrl")} />
                  </FormField>

                  <FormField id="ci-refs" label="Allowed Git Refs (comma-separated)" error={createForm.formState.errors.allowedGitRefsText?.message}>
                    <input id="ci-refs" className="input w-full" {...createForm.register("allowedGitRefsText")} />
                  </FormField>

                  <FormField id="ci-envs" label="Allowed Environments (comma-separated)" error={createForm.formState.errors.allowedEnvironmentsText?.message}>
                    <input id="ci-envs" className="input w-full" {...createForm.register("allowedEnvironmentsText")} />
                  </FormField>

                  <div className="flex gap-2 md:col-span-2">
                    <button type="submit" className="btn btn-primary" disabled={createMut.isPending}>
                      {createMut.isPending ? "Creating..." : "Create Integration"}
                    </button>
                    <button type="button" className="btn" onClick={() => setShowCreateForm(false)}>
                      Cancel
                    </button>
                  </div>
                </form>
              </Card>
            )}

            <QueryState
              q={integrationsQ}
              isEmpty={(rows) => rows.length === 0}
              empty={<EmptyState title="No CI/CD integrations connected" hint="Create an integration binding a repository, project, branch policy, and scoped machine credentials." />}
            >
              {(rows) => (
                <div className="grid gap-3 md:grid-cols-2">
                  {rows.map((item) => (
                    <Card key={item.id} className={selectedIntegrationId === item.id ? "border-brand/60" : ""}>
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <div className="flex flex-wrap items-center gap-2">
                            <h3 className="font-medium">{item.integrationName}</h3>
                            <span className={`rounded border px-2 py-0.5 text-[11px] ${badgeTone(item.status)}`}>{item.status}</span>
                            <span className={`rounded border px-2 py-0.5 text-[11px] ${badgeTone(item.connectivityStatus)}`}>{item.connectivityStatus}</span>
                          </div>
                          <p className="mt-1 text-[12px] text-muted">
                            Project: <strong>{item.projectName}</strong> · Provider: <span className="mono">{item.providerType}</span>
                          </p>
                          <p className="mono mt-0.5 text-[12px] text-ink">{item.canonicalRepoIdentity}</p>
                        </div>
                        <button
                          type="button"
                          className="btn h-8 text-[12px]"
                          onClick={() => {
                            setOneTimeSecret(null);
                            setSelectedIntegrationId((prev) => (prev === item.id ? "" : item.id));
                          }}
                        >
                          {selectedIntegrationId === item.id ? "Close" : "Manage Tokens & Webhook"}
                        </button>
                      </div>

                      <div className="mt-2 flex flex-wrap gap-2 text-[11px] text-muted">
                        <span>Refs: {item.allowedGitRefs.join(", ")}</span>
                        <span>· Envs: {item.allowedEnvironments.join(", ")}</span>
                      </div>

                      {canManage && (
                        <div className="mt-3 flex flex-wrap gap-2">
                          {item.status === "ACTIVE" ? (
                            <button
                              type="button"
                              className="btn h-7 text-[12px]"
                              onClick={() => toggleStatusMut.mutate({ id: item.id, enable: false })}
                            >
                              Disable
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="btn h-7 text-[12px]"
                              onClick={() => toggleStatusMut.mutate({ id: item.id, enable: true })}
                            >
                              Enable
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn h-7 text-[12px] text-danger"
                            onClick={() => deleteMut.mutate(item.id)}
                          >
                            Delete
                          </button>
                        </div>
                      )}
                    </Card>
                  ))}
                </div>
              )}
            </QueryState>

            {selectedIntegration && (
              <Card className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line pb-2">
                  <div>
                    <h2 className="font-medium">Credentials &amp; Webhook — {selectedIntegration.integrationName}</h2>
                    <p className="text-[12px] text-muted">
                      Integration ID: <span className="mono">{selectedIntegration.id}</span> · Webhook path:{" "}
                      <span className="mono">/api/v1/webhooks/github/{selectedIntegration.id}</span>
                    </p>
                  </div>
                </div>

                {oneTimeSecret && (
                  <div role="alert" className="rounded-lg border border-warning/50 bg-warning/10 p-3 text-[13px]">
                    <div className="flex items-center justify-between gap-2">
                      <strong className="text-warning">One-Time Machine Token Generated</strong>
                      <button type="button" className="btn h-7 text-[11px]" onClick={() => setOneTimeSecret(null)}>
                        Dismiss &amp; Clear
                      </button>
                    </div>
                    <p className="mt-1 text-[12px] text-muted">{oneTimeSecret.securityWarning}</p>
                    <pre className="glass-strong mono mt-2 overflow-x-auto rounded p-2 text-[12px]" data-testid="one-time-machine-token">
                      {oneTimeSecret.plaintextToken}
                    </pre>
                  </div>
                )}

                {canManage && (
                  <form className="flex flex-wrap items-end gap-2" onSubmit={credForm.handleSubmit((v) => createCredMut.mutate(v))}>
                    <FormField id="cred-label" label="Credential Label" error={credForm.formState.errors.label?.message}>
                      <input id="cred-label" className="input" {...credForm.register("label")} />
                    </FormField>
                    <FormField id="cred-days" label="Expires (days)" error={credForm.formState.errors.expiresInDays?.message}>
                      <input id="cred-days" type="number" className="input w-28" {...credForm.register("expiresInDays", { valueAsNumber: true })} />
                    </FormField>
                    <button type="submit" className="btn btn-primary" disabled={createCredMut.isPending || selectedIntegration.status !== "ACTIVE"}>
                      Generate Scoped Token
                    </button>
                  </form>
                )}

                <div>
                  <h3 className="mb-2 text-[13px] font-medium">Issued Credentials (Hashed at Rest)</h3>
                  {selectedIntegration.credentials.length === 0 ? (
                    <p className="text-[12px] text-muted">No machine credentials generated for this integration.</p>
                  ) : (
                    <DataTable
                      caption="Machine credentials"
                      rows={selectedIntegration.credentials}
                      rowKey={(c) => c.id}
                      columns={[
                        { key: "id", header: "Credential ID", render: (c) => <span className="mono text-[12px]">{c.publicCredentialId}</span> },
                        { key: "lbl", header: "Label", render: (c) => c.label },
                        { key: "scopes", header: "Scopes", render: (c) => <span className="mono text-[11px]">{c.allowedScopes.join(", ")}</span> },
                        { key: "st", header: "Status", render: (c) => <span className={`rounded border px-2 py-0.5 text-[11px] ${badgeTone(c.status)}`}>{c.status}</span> },
                        { key: "exp", header: "Expires", render: (c) => c.expiresAt.slice(0, 10) },
                        {
                          key: "act",
                          header: "Actions",
                          render: (c) =>
                            canManage && c.status === "ACTIVE" ? (
                              <div className="flex gap-1">
                                <button
                                  type="button"
                                  className="btn h-7 text-[11px]"
                                  onClick={() => rotateCredMut.mutate({ intId: selectedIntegration.id, credId: c.id })}
                                >
                                  Rotate
                                </button>
                                <button
                                  type="button"
                                  className="btn h-7 text-[11px] text-danger"
                                  onClick={() => revokeCredMut.mutate({ intId: selectedIntegration.id, credId: c.id })}
                                >
                                  Revoke
                                </button>
                              </div>
                            ) : (
                              <span className="text-[12px] text-muted">—</span>
                            ),
                        },
                      ]}
                    />
                  )}
                </div>

                {canManage && (
                  <div className="border-t border-line pt-3">
                    <h3 className="mb-2 text-[13px] font-medium">GitHub Webhook HMAC-SHA256 Secret</h3>
                    <div className="flex flex-wrap items-end gap-2">
                      <FormField id="wh-secret" label="New Webhook Secret (16–256 chars)">
                        <input
                          id="wh-secret"
                          type="password"
                          className="input w-72"
                          value={webhookSecretInput}
                          onChange={(e) => setWebhookSecretInput(e.target.value)}
                          placeholder="Enter high-entropy HMAC secret"
                        />
                      </FormField>
                      <button
                        type="button"
                        className="btn"
                        disabled={webhookSecretInput.trim().length < 16 || webhookMut.isPending}
                        onClick={() => webhookMut.mutate()}
                      >
                        {selectedIntegration.webhookConfig ? `Rotate Secret (v${selectedIntegration.webhookConfig.secretVersion})` : "Save Webhook Secret"}
                      </button>
                    </div>
                  </div>
                )}

                {deliveriesQ.data && deliveriesQ.data.length > 0 && (
                  <div className="border-t border-line pt-3">
                    <h3 className="mb-2 text-[13px] font-medium">Recent Signed Webhook Deliveries</h3>
                    <DataTable
                      caption="Webhook deliveries"
                      rows={deliveriesQ.data}
                      rowKey={(d) => d.id}
                      pageSize={5}
                      columns={[
                        { key: "del", header: "Delivery ID", render: (d) => <span className="mono text-[11px]">{d.providerDeliveryId}</span> },
                        { key: "ev", header: "Event", render: (d) => d.eventType },
                        { key: "st", header: "Result", render: (d) => <span className={`rounded border px-2 py-0.5 text-[11px] ${badgeTone(d.processingStatus)}`}>{d.processingStatus}</span> },
                        { key: "msg", header: "Detail", render: (d) => d.sanitizedReason ?? "—" },
                        { key: "ts", header: "Received", render: (d) => d.receivedAt.slice(0, 19).replace("T", " ") },
                      ]}
                    />
                  </div>
                )}
              </Card>
            )}
          </div>
        )}

        {activeTab === "Pipeline Runs" && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-end gap-3">
              <div className="min-w-64 flex-1">
                <SearchInput label="Filter executions" value={execSearch} onChange={setExecSearch} />
              </div>
              <div className="w-48">
                <SelectField
                  id="exec-outcome"
                  label="Gate / Status"
                  value={execOutcomeFilter}
                  onChange={setExecOutcomeFilter}
                  options={["All", "PASS", "BLOCK", "REVIEW_REQUIRED", "FAILED", "CANCELLED", "TIMED_OUT"]}
                />
              </div>
            </div>

            <QueryState
              q={executionsQ}
              isEmpty={(rows) => rows.length === 0}
              empty={<EmptyState title="No CI/CD pipeline runs yet" hint="Trigger a run from GitHub Actions, GitLab CI, Jenkins, or deployshield-gate.mjs." />}
            >
              {() => (
                <DataTable
                  caption="CI/CD pipeline executions"
                  rows={filteredExecutions}
                  rowKey={(e: CiPipelineExecution) => e.id}
                  pageSize={10}
                  columns={[
                    {
                      key: "repo",
                      header: "Repository / Ref",
                      render: (e) => (
                        <div>
                          <div className="mono text-[12px] font-medium">{e.repositoryIdentity}</div>
                          <div className="text-[11px] text-muted">{e.gitRef} · {e.commitSha.slice(0, 8)}</div>
                        </div>
                      ),
                    },
                    { key: "proj", header: "Project / Env", render: (e) => `${e.projectName} (${e.environment})` },
                    { key: "src", header: "Source Verification", render: (e) => <span className={`rounded border px-2 py-0.5 text-[11px] ${badgeTone(e.sourceVerificationStatus)}`}>{e.sourceVerificationStatus}</span> },
                    { key: "st", header: "Execution Status", render: (e) => e.status },
                    {
                      key: "gate",
                      header: "Gate Decision",
                      render: (e) => (
                        <div className="flex flex-col gap-0.5">
                          <span className={`inline-block w-fit rounded border px-2 py-0.5 text-[11px] ${badgeTone(e.gateDecision)}`}>
                            {e.gateDecision ?? "PENDING"}
                          </span>
                          <span className="mono text-[10px] text-muted">
                            {e.continuationAllowed ? "ALLOW (SOURCE_STAGE_ONLY)" : "DENIED"}
                          </span>
                        </div>
                      ),
                    },
                    {
                      key: "act",
                      header: "Inspect",
                      render: (e) => (
                        <div className="flex gap-1">
                          <button type="button" className="btn h-7 text-[12px]" onClick={() => setSelectedExecId(e.id)}>
                            Timeline
                          </button>
                          {canManage && !["COMPLETED", "FAILED", "CANCELLED", "TIMED_OUT"].includes(e.status) && (
                            <button type="button" className="btn h-7 text-[12px] text-danger" onClick={() => cancelExecMut.mutate(e.id)}>
                              Cancel
                            </button>
                          )}
                        </div>
                      ),
                    },
                  ]}
                />
              )}
            </QueryState>

            {selectedExecId && execDetailQ.data && (
              <Card className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line pb-2">
                  <div>
                    <h3 className="font-medium">Execution Timeline — {execDetailQ.data.repositoryIdentity}</h3>
                    <p className="mono text-[11px] text-muted">
                      Exec: {execDetailQ.data.id} · Commit: {execDetailQ.data.commitSha} · Checksum: {execDetailQ.data.sourceChecksum ?? "—"}
                    </p>
                  </div>
                  <button type="button" className="btn h-7 text-[12px]" onClick={() => setSelectedExecId("")}>
                    Close
                  </button>
                </div>

                {execDetailQ.data.sanitizedFailureReason && (
                  <div className="rounded border border-danger/40 bg-danger/10 p-2 text-[12px] text-danger">
                    {execDetailQ.data.sanitizedFailureReason}
                  </div>
                )}

                <div className="flex flex-wrap gap-2 text-[12px]">
                  {execDetailQ.data.scanId && (
                    <Link className="btn h-7 text-[12px]" to={`/app/scans/${execDetailQ.data.scanId}`}>
                      Inspect Scan
                    </Link>
                  )}
                  <Link className="btn h-7 text-[12px]" to="/app/findings">
                    View Findings
                  </Link>
                  <Link className="btn h-7 text-[12px]" to="/app/graph">
                    Attack Graph
                  </Link>
                  <Link className="btn h-7 text-[12px]" to="/app/remediation">
                    Remediation
                  </Link>
                  <Link className="btn h-7 text-[12px]" to="/app/policy-gates">
                    Policy Gates
                  </Link>
                </div>

                <ol className="space-y-1.5 border-l border-line pl-3">
                  {execDetailQ.data.events.map((ev) => (
                    <li key={ev.id} className="text-[12px]">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="mono text-brand">#{ev.eventSequence}</span>
                        <strong>{ev.eventType}</strong>
                        <span className="mono text-[11px] text-muted">{ev.newStatus}</span>
                        <span className="text-[11px] text-muted">{ev.occurredAt.slice(0, 19).replace("T", " ")}</span>
                      </div>
                      {ev.details && <div className="text-muted">{ev.details}</div>}
                    </li>
                  ))}
                </ol>
              </Card>
            )}
          </div>
        )}

        {activeTab === "Setup Templates" && (
          <Card className="space-y-3">
            <Tabs tabs={TEMPLATE_TABS} value={templateTab} onChange={setTemplateTab} />
            {templateTab === TEMPLATE_TABS[0] && (
              <>
                <p className="text-[13px] text-muted">
                  First-class GitHub Actions integration executing <span className="mono">integrations/ci-client/deployshield-gate.mjs</span> with least privilege (<span className="mono">contents: read</span>) and explicit fork isolation.
                </p>
                <pre className="glass-strong mono overflow-x-auto rounded-lg p-3 text-[12px]">{GH_WORKFLOW_SNIPPET}</pre>
              </>
            )}
            {templateTab === TEMPLATE_TABS[1] && (
              <>
                <p className="text-[13px] text-muted">
                  <strong>TEMPLATE_AVAILABLE</strong>: Reuses DeployShield&apos;s machine bearer endpoints (<span className="mono">/api/v1/ci/pipelines/**</span>).
                </p>
                <pre className="glass-strong mono overflow-x-auto rounded-lg p-3 text-[12px]">{GITLAB_SNIPPET}</pre>
              </>
            )}
            {templateTab === TEMPLATE_TABS[2] && (
              <>
                <p className="text-[13px] text-muted">
                  <strong>TEMPLATE_AVAILABLE</strong>: Declarative Jenkins pipeline bound to Secret text credentials.
                </p>
                <pre className="glass-strong mono overflow-x-auto rounded-lg p-3 text-[12px]">{JENKINS_SNIPPET}</pre>
              </>
            )}
          </Card>
        )}
      </TabPanel>
    </>
  );
}
