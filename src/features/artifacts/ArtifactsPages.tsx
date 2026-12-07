import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/services/adapters";
import { useProject } from "@/app/providers";
import { Card, DemoBanner, EmptyState, FormField, PageHeader, QueryState, ResponsiveData, SelectField, SeverityBadge, Tabs, TabPanel } from "@/components/ui";
import { isDemoMode } from "@/lib/demo/mode";
import type { ContainerArtifactRecord } from "@/types";

export function ArtifactsPage() {
  const demo = isDemoMode();
  const qc = useQueryClient();
  const { projectId, projects } = useProject();
  const [imageRef, setImageRef] = useState("");
  const [registryId, setRegistryId] = useState("");
  const [commitSha, setCommitSha] = useState("");
  const [err, setErr] = useState("");

  const q = useQuery({
    queryKey: ["artifacts"],
    queryFn: () => api.artifacts!.listAll(),
    enabled: !demo && !!api.artifacts,
  });
  const regQ = useQuery({
    queryKey: ["registries"],
    queryFn: () => api.artifacts!.listRegistries(),
    enabled: !demo && !!api.artifacts,
  });

  const regMutation = useMutation({
    mutationFn: () => {
      const targetPid = projectId || projects[0]?.id;
      if (!targetPid) throw new Error("Select or create a project first.");
      return api.artifacts!.register(targetPid, {
        imageReference: imageRef.trim(),
        registryId: registryId || undefined,
        sourceCommitSha: commitSha.trim() || undefined,
      });
    },
    onSuccess: () => {
      setImageRef("");
      setCommitSha("");
      setErr("");
      qc.invalidateQueries({ queryKey: ["artifacts"] });
    },
    onError: (e: Error) => setErr(e.message),
  });

  if (demo) {
    return (
      <>
        <PageHeader title="Container Artifacts" subtitle="OCI image digest verification, isolated scanning, Cosign signatures & ARTIFACT_DEPLOYMENT gates" />
        <DemoBanner>Container artifact verification and registry acquisition are disabled in frontend-only demo mode.</DemoBanner>
        <EmptyState title="Switch to backend mode to inspect live OCI artifacts" />
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Container Artifacts"
        subtitle="Immutable SHA-256 digest verification, isolated Trivy image scanning, Cosign signatures & provenance"
        actions={<Link className="btn" to="/app/registries">Registries & Trust Policies</Link>}
      />
      <Card className="mb-4">
        <h2 className="mb-2 font-medium">Register Container Artifact</h2>
        {err && <div className="mb-2 rounded border border-danger/40 bg-danger/10 p-2 text-[12px] text-danger">{err}</div>}
        <form className="grid gap-3 md:grid-cols-4" onSubmit={(e) => { e.preventDefault(); if (imageRef.trim()) regMutation.mutate(); }}>
          <FormField id="art-ref" label="OCI Image Reference (digest-pinned recommended)">
            <input id="art-ref" className="input mono" placeholder="localhost:5050/demo/app@sha256:..." value={imageRef} onChange={(e) => setImageRef(e.target.value)} />
          </FormField>
          <div>
            <SelectField
              id="art-reg"
              label="Registry (optional)"
              value={registryId}
              onChange={setRegistryId}
              options={["", ...(regQ.data ?? []).map((r) => r.id)]}
            />
          </div>
          <FormField id="art-sha" label="Linked Commit SHA (optional)">
            <input id="art-sha" className="input mono" placeholder="40-char Git SHA" value={commitSha} onChange={(e) => setCommitSha(e.target.value)} />
          </FormField>
          <div className="flex items-end">
            <button className="btn btn-primary w-full" disabled={regMutation.isPending || !imageRef.trim()}>Register Artifact</button>
          </div>
        </form>
      </Card>

      <QueryState q={q} isEmpty={(rows) => !rows.length} empty={<EmptyState title="No container artifacts registered yet" />}>
        {(rows: ContainerArtifactRecord[]) => (
          <ResponsiveData
            caption="Container Artifacts"
            rows={rows}
            rowKey={(a) => a.id}
            cardTitle={(a) => a.repositoryName}
            columns={[
              { key: "ref", header: "Repository & Reference", render: (a) => <Link className="text-brand font-medium mono" to={`/app/artifacts/${a.id}`}>{a.repositoryName}{a.requestedTag ? `:${a.requestedTag}` : ""}</Link> },
              { key: "host", header: "Registry Host", render: (a) => <span className="mono text-[12px]">{a.registryHost}</span> },
              { key: "dig", header: "Manifest Digest", render: (a) => <span className="mono text-[12px]">{a.manifestDigest ? `${a.manifestDigest.slice(0, 22)}...` : "Unverified tag"}</span> },
              { key: "status", header: "Digest Status", render: (a) => <span className={`rounded px-2 py-0.5 text-[11px] font-medium ${a.digestVerificationStatus === "VERIFIED" ? "bg-success/15 text-success" : "bg-warning/15 text-warning"}`}>{a.digestVerificationStatus}</span> },
              { key: "plat", header: "Platform", render: (a) => (a.osName && a.architecture ? `${a.osName}/${a.architecture}` : "—") },
              { key: "act", header: "Inspect", render: (a) => <Link className="btn h-7 text-[12px]" to={`/app/artifacts/${a.id}`}>Inspect</Link> },
            ]}
          />
        )}
      </QueryState>
    </>
  );
}

const ART_TABS = ["Overview", "Image Findings", "Image SBOM", "Authorization History"];

export function ArtifactDetailPage() {
  const { artifactId } = useParams();
  const demo = isDemoMode();
  const qc = useQueryClient();
  const [tab, setTab] = useState("Overview");
  const [env, setEnv] = useState("PRODUCTION");
  const [msg, setMsg] = useState("");

  const detailQ = useQuery({
    queryKey: ["artifact-detail", artifactId],
    queryFn: () => api.artifacts!.detail(artifactId!),
    enabled: !demo && !!artifactId && !!api.artifacts,
    refetchInterval: (q) => {
      const latest = q.state.data?.scans?.[0]?.status;
      return latest && ["QUEUED", "ACQUIRING", "VERIFYING", "SCANNING", "ANALYZING"].includes(latest) ? 2000 : false;
    },
  });
  const findingsQ = useQuery({
    queryKey: ["artifact-findings", artifactId],
    queryFn: () => api.artifacts!.findings(artifactId!),
    enabled: !demo && !!artifactId && !!api.artifacts && tab === "Image Findings",
  });
  const sbomQ = useQuery({
    queryKey: ["artifact-sbom", artifactId],
    queryFn: () => api.artifacts!.sbom(artifactId!),
    enabled: !demo && !!artifactId && !!api.artifacts && tab === "Image SBOM",
    retry: 0,
  });

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["artifact-detail", artifactId] });
    qc.invalidateQueries({ queryKey: ["artifact-findings", artifactId] });
    qc.invalidateQueries({ queryKey: ["artifact-sbom", artifactId] });
  };

  const scanMut = useMutation({ mutationFn: () => api.artifacts!.triggerScan(artifactId!), onSuccess: () => { setMsg("Artifact scan queued."); refresh(); } });
  const sigMut = useMutation({ mutationFn: () => api.artifacts!.verifySignature(artifactId!), onSuccess: (r) => { setMsg(`Signature check: ${r.verificationStatus}`); refresh(); }, onError: (e: Error) => setMsg(e.message) });
  const provMut = useMutation({ mutationFn: () => api.artifacts!.verifyProvenance(artifactId!), onSuccess: (r) => { setMsg(`Provenance check: ${r.verificationStatus}`); refresh(); }, onError: (e: Error) => setMsg(e.message) });
  const gateMut = useMutation({ mutationFn: () => api.artifacts!.evaluateGate(artifactId!, { environment: env }), onSuccess: (r) => { setMsg(`ARTIFACT_DEPLOYMENT Decision: ${r.decision} (eligible=${r.eligible})`); refresh(); }, onError: (e: Error) => setMsg(e.message) });

  const downloadSbom = async () => {
    const res = await api.artifacts!.downloadSbom(artifactId!);
    const url = URL.createObjectURL(res.blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = res.filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (demo) {
    return <><PageHeader title="Artifact Detail" /><DemoBanner>Live backend mode required.</DemoBanner></>;
  }

  return (
    <QueryState q={detailQ}>
      {(b) => {
        const a = b.artifact;
        const latestScan = b.scans?.[0];
        const latestAuth = b.authorizations?.[0];
        return (
          <>
            <PageHeader
              title={a.repositoryName}
              subtitle={a.immutableReference || a.requestedRef}
              actions={
                <div className="flex flex-wrap gap-2">
                  <button className="btn btn-primary" onClick={() => scanMut.mutate()} disabled={scanMut.isPending}>Scan Image</button>
                  <button className="btn" onClick={() => sigMut.mutate()} disabled={sigMut.isPending}>Verify Cosign Signature</button>
                  <button className="btn" onClick={() => provMut.mutate()} disabled={provMut.isPending}>Verify Provenance</button>
                </div>
              }
            />
            {msg && <div className="mb-3 rounded border border-brand/40 bg-brand/10 p-2 text-[13px]">{msg}</div>}
            <Tabs tabs={ART_TABS} value={tab} onChange={setTab} />

            <TabPanel tabs={ART_TABS} value={tab}>
              {tab === "Overview" && (
                <div className="space-y-4">
                  <div className="grid gap-3 md:grid-cols-4">
                    <Card>
                      <div className="text-[12px] text-muted">Digest Status</div>
                      <div className="mt-1 font-semibold">{a.digestVerificationStatus}</div>
                      <div className="mt-1 mono text-[11px] break-all text-muted">{a.manifestDigest || "Not yet verified"}</div>
                    </Card>
                    <Card>
                      <div className="text-[12px] text-muted">Latest Image Scan</div>
                      <div className="mt-1 font-semibold">{latestScan ? latestScan.status : "NOT_SCANNED"}</div>
                      <div className="mt-1 text-[12px] text-muted">{latestScan ? `${latestScan.findingCount} findings (${latestScan.criticalCount} critical)` : "Run scan to inspect layers"}</div>
                    </Card>
                    <Card>
                      <div className="text-[12px] text-muted">Cosign Signature</div>
                      <div className="mt-1 font-semibold">{b.latestSignature ? b.latestSignature.verificationStatus : "UNVERIFIED"}</div>
                      <div className="mt-1 text-[11px] text-muted">{b.latestSignature?.diagnosticMessage || "Awaiting signature verification"}</div>
                    </Card>
                    <Card>
                      <div className="text-[12px] text-muted">SLSA / in-toto Provenance</div>
                      <div className="mt-1 font-semibold">{b.latestProvenance ? b.latestProvenance.verificationStatus : "UNVERIFIED"}</div>
                      <div className="mt-1 text-[11px] text-muted">{b.latestProvenance ? `Source gate: ${b.latestProvenance.sourceStageDecision}` : "Awaiting provenance verification"}</div>
                    </Card>
                  </div>

                  <Card>
                    <h2 className="mb-2 font-medium">Evaluate ARTIFACT_DEPLOYMENT Authorization</h2>
                    <div className="flex flex-wrap items-end gap-3">
                      <div className="w-48"><SelectField id="art-env" label="Target Environment" value={env} onChange={setEnv} options={["DEVELOPMENT", "TESTING", "STAGING", "PRODUCTION"]} /></div>
                      <button className="btn btn-primary" onClick={() => gateMut.mutate()} disabled={gateMut.isPending}>Evaluate Deployment Gate</button>
                    </div>
                    {latestAuth && (
                      <div className="mt-3 rounded border border-line bg-elevated/60 p-3 text-[13px]">
                        <div><b>Scope:</b> {latestAuth.authorizationScope} · <b>Decision:</b> {latestAuth.decision} · <b>Eligible:</b> {String(latestAuth.eligible)} · <b>Validity:</b> {latestAuth.validityStatus}</div>
                        <div className="mt-1 text-[12px] text-muted">Valid until: {latestAuth.validUntil}</div>
                      </div>
                    )}
                  </Card>
                </div>
              )}

              {tab === "Image Findings" && (
                <QueryState q={findingsQ} isEmpty={(rows) => !rows.length} empty={<EmptyState title="No vulnerabilities or secrets detected in image layers" />}>
                  {(rows) => (
                    <ResponsiveData
                      caption="Artifact Layer Findings"
                      rows={rows}
                      rowKey={(f) => f.id}
                      cardTitle={(f) => f.title}
                      columns={[
                        { key: "sev", header: "Severity", render: (f) => <SeverityBadge severity={f.severity} /> },
                        { key: "cve", header: "ID / CVE", render: (f) => <span className="mono text-[12px]">{f.cve || f.type}</span> },
                        { key: "pkg", header: "Package", render: (f) => `${f.packageName || "—"} ${f.installedVersion || ""}` },
                        { key: "fix", header: "Fix", render: (f) => f.fixedVersion || "—" },
                        { key: "kev", header: "KEV / Risk", render: (f) => `${f.kevListed ? "KEV · " : ""}${f.contextualScore ?? "—"}` },
                      ]}
                    />
                  )}
                </QueryState>
              )}

              {tab === "Image SBOM" && (
                <QueryState q={sbomQ}>
                  {(s) => (
                    <Card className="space-y-3">
                      <div className="flex items-center justify-between">
                        <div>
                          <div className="font-medium">CycloneDX {s.specVersion} ({s.componentCount} components)</div>
                          <div className="mono text-[12px] text-muted">SHA-256: {s.sha256Digest}</div>
                        </div>
                        <button className="btn btn-primary" onClick={downloadSbom}>Download CycloneDX JSON</button>
                      </div>
                      {s.sourceDiffJson && (
                        <div>
                          <div className="mb-1 text-[13px] font-medium">Source vs Container Image Diff</div>
                          <pre className="glass-strong mono overflow-x-auto rounded p-2 text-[12px]">{s.sourceDiffJson}</pre>
                        </div>
                      )}
                    </Card>
                  )}
                </QueryState>
              )}

              {tab === "Authorization History" && (
                <ResponsiveData
                  caption="ARTIFACT_DEPLOYMENT Authorizations"
                  rows={b.authorizations ?? []}
                  rowKey={(r) => r.id}
                  cardTitle={(r) => `${r.environment} · ${r.decision}`}
                  columns={[
                    { key: "env", header: "Environment", render: (r) => r.environment },
                    { key: "scope", header: "Scope", render: (r) => r.authorizationScope },
                    { key: "dec", header: "Decision", render: (r) => r.decision },
                    { key: "val", header: "Validity", render: (r) => r.validityStatus },
                    { key: "exp", header: "Valid Until", render: (r) => r.validUntil.slice(0, 19).replace("T", " ") },
                  ]}
                />
              )}
            </TabPanel>
          </>
        );
      }}
    </QueryState>
  );
}

export function RegistriesAndTrustPage() {
  const demo = isDemoMode();
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [baseUrl, setBaseUrl] = useState("http://127.0.0.1:5050");
  const [allowPriv, setAllowPriv] = useState(true);
  const [tlsVerify, setTlsVerify] = useState(false);

  const [tpName, setTpName] = useState("");
  const [tpPem, setTpPem] = useState("");

  const regQ = useQuery({ queryKey: ["registries"], queryFn: () => api.artifacts!.listRegistries(), enabled: !demo && !!api.artifacts });
  const tpQ = useQuery({ queryKey: ["trust-policies"], queryFn: () => api.artifacts!.listTrustPolicies(), enabled: !demo && !!api.artifacts });

  const createReg = useMutation({
    mutationFn: () => api.artifacts!.createRegistry({
      name: name.trim(),
      baseUrl: baseUrl.trim(),
      registryType: allowPriv ? "LOCAL_DEV" : "OCI_V2",
      tlsVerify,
      allowPrivateNetwork: allowPriv,
    }),
    onSuccess: () => { setName(""); qc.invalidateQueries({ queryKey: ["registries"] }); },
  });
  const testReg = useMutation({ mutationFn: (id: string) => api.artifacts!.testRegistry(id), onSuccess: () => qc.invalidateQueries({ queryKey: ["registries"] }) });
  const createTp = useMutation({
    mutationFn: () => api.artifacts!.createTrustPolicy({ name: tpName.trim(), signerType: "COSIGN_KEY", publicKeyPem: tpPem }),
    onSuccess: () => { setTpName(""); setTpPem(""); qc.invalidateQueries({ queryKey: ["trust-policies"] }); },
  });
  const revokeTp = useMutation({ mutationFn: (id: string) => api.artifacts!.revokeTrustPolicy(id), onSuccess: () => qc.invalidateQueries({ queryKey: ["trust-policies"] }) });

  if (demo) {
    return <><PageHeader title="Registries & Trust Policies" /><DemoBanner>Backend mode required.</DemoBanner></>;
  }

  return (
    <div className="space-y-4">
      <PageHeader title="Container Registries & Cosign Trust Policies" subtitle="Configure SSRF-validated OCI registries and immutable cryptographic trust keys" />
      <Card>
        <h2 className="mb-2 font-medium">Add Container Registry</h2>
        <form className="grid gap-3 md:grid-cols-5" onSubmit={(e) => { e.preventDefault(); if (name && baseUrl) createReg.mutate(); }}>
          <FormField id="rg-name" label="Name"><input id="rg-name" className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="Local OCI Registry" /></FormField>
          <FormField id="rg-url" label="Base URL"><input id="rg-url" className="input mono" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} /></FormField>
          <div className="flex items-end pb-2"><label className="flex items-center gap-2 text-[13px]"><input type="checkbox" checked={allowPriv} onChange={(e) => setAllowPriv(e.target.checked)} />Allow Private Dev</label></div>
          <div className="flex items-end pb-2"><label className="flex items-center gap-2 text-[13px]"><input type="checkbox" checked={tlsVerify} onChange={(e) => setTlsVerify(e.target.checked)} />Verify TLS</label></div>
          <div className="flex items-end"><button className="btn btn-primary w-full" disabled={createReg.isPending || !name}>Add Registry</button></div>
        </form>
        <div className="mt-4">
          <QueryState q={regQ}>
            {(rows) => (
              <ResponsiveData
                caption="Registries"
                rows={rows}
                rowKey={(r) => r.id}
                cardTitle={(r) => r.name}
                columns={[
                  { key: "n", header: "Name", render: (r) => r.name },
                  { key: "u", header: "Host / URL", render: (r) => <span className="mono text-[12px]">{r.baseUrl}</span> },
                  { key: "c", header: "Connectivity", render: (r) => `${r.connectivityStatus} ${r.connectivityMessage ? `(${r.connectivityMessage})` : ""}` },
                  { key: "a", header: "Test", render: (r) => <button className="btn h-7" onClick={() => testReg.mutate(r.id)}>Test v2 API</button> },
                ]}
              />
            )}
          </QueryState>
        </div>
      </Card>

      <Card>
        <h2 className="mb-2 font-medium">Cosign Trust Policies</h2>
        <form className="grid gap-3 md:grid-cols-3" onSubmit={(e) => { e.preventDefault(); if (tpName && tpPem) createTp.mutate(); }}>
          <FormField id="tp-name" label="Trust Policy Name"><input id="tp-name" className="input" value={tpName} onChange={(e) => setTpName(e.target.value)} placeholder="Org Release Key v1" /></FormField>
          <FormField id="tp-pem" label="Cosign Public Key PEM"><textarea id="tp-pem" className="input mono h-20" value={tpPem} onChange={(e) => setTpPem(e.target.value)} placeholder="-----BEGIN PUBLIC KEY-----" /></FormField>
          <div className="flex items-end"><button className="btn btn-primary w-full" disabled={createTp.isPending || !tpName || !tpPem}>Activate Trust Policy</button></div>
        </form>
        <div className="mt-4">
          <QueryState q={tpQ}>
            {(rows) => (
              <ResponsiveData
                caption="Trust Policies"
                rows={rows}
                rowKey={(p) => p.id}
                cardTitle={(p) => p.name}
                columns={[
                  { key: "n", header: "Name", render: (p) => p.name },
                  { key: "t", header: "Type", render: (p) => `${p.signerType} (v${p.activeVersionNumber})` },
                  { key: "fp", header: "Key SHA-256", render: (p) => <span className="mono text-[12px]">{p.keyFingerprintSha256 ? `${p.keyFingerprintSha256.slice(0, 18)}...` : p.oidcIssuer}</span> },
                  { key: "s", header: "Status", render: (p) => p.status },
                  { key: "r", header: "Action", render: (p) => p.status === "ACTIVE" ? <button className="btn h-7 text-danger" onClick={() => revokeTp.mutate(p.id)}>Revoke</button> : "—" },
                ]}
              />
            )}
          </QueryState>
        </div>
      </Card>
    </div>
  );
}
