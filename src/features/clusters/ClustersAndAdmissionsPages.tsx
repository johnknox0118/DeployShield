import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/services/adapters";
import { Card, DemoBanner, EmptyState, FormField, PageHeader, QueryState, ResponsiveData, SelectField } from "@/components/ui";
import { isDemoMode } from "@/lib/demo/mode";

export function ClustersPage() {
  const demo = isDemoMode();
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [ident, setIdent] = useState("kind-deployshield");
  const [env, setEnv] = useState("PRODUCTION");
  const [issuedToken, setIssuedToken] = useState("");
  const [selectedClusterId, setSelectedClusterId] = useState("");
  const [yamlPreview, setYamlPreview] = useState("");

  const q = useQuery({ queryKey: ["k8s-clusters"], queryFn: () => api.kubernetes!.listClusters(), enabled: !demo && !!api.kubernetes });

  const createMut = useMutation({
    mutationFn: () => api.kubernetes!.registerCluster({ name: name.trim(), clusterIdentifier: ident.trim(), environment: env, enforcementMode: "ENFORCE" }),
    onSuccess: (res) => {
      setName("");
      setIssuedToken(res.webhookBearerToken);
      setSelectedClusterId(res.cluster.id);
      qc.invalidateQueries({ queryKey: ["k8s-clusters"] });
    },
  });

  const modeMut = useMutation({
    mutationFn: ({ id, mode }: { id: string; mode: "ENFORCE" | "AUDIT" }) =>
      api.kubernetes!.updateMode(id, { enforcementMode: mode }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["k8s-clusters"] }),
  });

  const fetchYaml = async (id: string) => {
    const res = await api.kubernetes!.webhookManifest(id);
    setSelectedClusterId(id);
    setYamlPreview(res.yaml);
  };

  if (demo) {
    return (
      <>
        <PageHeader title="Kubernetes Clusters" subtitle="Register clusters and enforce ValidatingAdmissionWebhook controls" />
        <DemoBanner>Kubernetes cluster admission webhooks are disabled in demo mode.</DemoBanner>
        <EmptyState title="Switch to backend mode to manage live clusters" />
      </>
    );
  }

  return (
    <div className="space-y-4">
      <PageHeader title="Kubernetes Clusters" subtitle="Configure ValidatingAdmissionWebhook (admission.k8s.io/v1) enforcement & namespace bindings" />
      {issuedToken && (
        <Card className="border-brand/50 bg-brand/10">
          <div className="font-medium">One-Time Cluster Webhook Bearer Token (copy now — never shown again):</div>
          <pre className="mt-1 mono text-[12px] break-all">{issuedToken}</pre>
        </Card>
      )}
      <Card>
        <h2 className="mb-2 font-medium">Register Kubernetes Cluster</h2>
        <form className="grid gap-3 md:grid-cols-4" onSubmit={(e) => { e.preventDefault(); if (name && ident) createMut.mutate(); }}>
          <FormField id="cl-n" label="Cluster Name"><input id="cl-n" className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="Local Kind Prod" /></FormField>
          <FormField id="cl-id" label="Identifier"><input id="cl-id" className="input mono" value={ident} onChange={(e) => setIdent(e.target.value)} /></FormField>
          <div><SelectField id="cl-env" label="Default Environment" value={env} onChange={setEnv} options={["DEVELOPMENT", "TESTING", "STAGING", "PRODUCTION"]} /></div>
          <div className="flex items-end"><button className="btn btn-primary w-full" disabled={createMut.isPending || !name}>Register Cluster</button></div>
        </form>
      </Card>

      <QueryState q={q} isEmpty={(rows) => !rows.length} empty={<EmptyState title="No Kubernetes clusters registered" />}>
        {(rows) => (
          <ResponsiveData
            caption="Registered Clusters"
            rows={rows}
            rowKey={(c) => c.id}
            cardTitle={(c) => c.name}
            columns={[
              { key: "n", header: "Cluster", render: (c) => `${c.name} (${c.clusterIdentifier})` },
              { key: "e", header: "Environment", render: (c) => c.environment },
              { key: "m", header: "Mode", render: (c) => <span className={`rounded px-2 py-0.5 text-[11px] font-medium ${c.enforcementMode === "ENFORCE" ? "bg-brand/15 text-brand" : "bg-warning/15 text-warning"}`}>{c.enforcementMode}</span> },
              { key: "f", header: "FailurePolicy", render: (c) => c.failPolicy },
              { key: "t", header: "Token Prefix", render: (c) => <span className="mono text-[12px]">{c.webhookTokenPrefix}...</span> },
              {
                key: "a",
                header: "Actions",
                render: (c) => (
                  <div className="flex gap-2">
                    <button className="btn h-7" onClick={() => modeMut.mutate({ id: c.id, mode: c.enforcementMode === "ENFORCE" ? "AUDIT" : "ENFORCE" })}>
                      Switch to {c.enforcementMode === "ENFORCE" ? "AUDIT" : "ENFORCE"}
                    </button>
                    <button className="btn h-7" onClick={() => fetchYaml(c.id)}>Webhook YAML</button>
                  </div>
                ),
              },
            ]}
          />
        )}
      </QueryState>

      {yamlPreview && (
        <Card>
          <h2 className="mb-2 font-medium">ValidatingWebhookConfiguration YAML ({selectedClusterId})</h2>
          <pre className="glass-strong mono overflow-x-auto rounded p-3 text-[12px]">{yamlPreview}</pre>
        </Card>
      )}
    </div>
  );
}

export function AdmissionsPage() {
  const demo = isDemoMode();
  const q = useQuery({
    queryKey: ["k8s-admissions"],
    queryFn: () => api.kubernetes!.listAdmissions(),
    enabled: !demo && !!api.kubernetes,
    refetchInterval: 5000,
  });

  if (demo) {
    return <><PageHeader title="Kubernetes Admission Audit" /><DemoBanner>No live cluster admission stream in demo mode.</DemoBanner></>;
  }

  return (
    <>
      <PageHeader title="Kubernetes Admission Decisions" subtitle="Real-time ValidatingAdmissionWebhook allow/deny telemetry across clusters" />
      <QueryState q={q} isEmpty={(rows) => !rows.length} empty={<EmptyState title="No Kubernetes AdmissionReview events recorded yet" />}>
        {(rows) => (
          <ResponsiveData
            caption="Kubernetes Admission Events"
            rows={rows}
            rowKey={(e) => e.id}
            cardTitle={(e) => `${e.resourceKind}/${e.resourceName}`}
            columns={[
              { key: "res", header: "Workload", render: (e) => `${e.resourceKind} ${e.namespaceName}/${e.resourceName}${e.dryRun ? " (dryRun)" : ""}` },
              { key: "out", header: "Outcome", render: (e) => <span className={`rounded px-2 py-0.5 text-[11px] font-medium ${e.allowed ? "bg-success/15 text-success" : "bg-danger/15 text-danger"}`}>{e.decisionOutcome}</span> },
              { key: "mode", header: "Mode", render: (e) => e.enforcementMode },
              { key: "lat", header: "Latency", render: (e) => `${e.latencyMs} ms` },
              { key: "img", header: "Images Inspected", render: (e) => <span className="mono text-[11px]">{e.imagesInspectedJson}</span> },
              { key: "why", header: "Denial / Audit Notes", render: (e) => <span className="text-[12px] text-danger">{e.denialReasonsJson === "[]" ? "—" : e.denialReasonsJson}</span> },
            ]}
          />
        )}
      </QueryState>
    </>
  );
}
