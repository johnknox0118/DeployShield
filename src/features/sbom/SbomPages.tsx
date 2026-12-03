import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import { api } from "@/services/adapters";
import { useProject } from "@/app/providers";
import { useProjectQuery } from "@/hooks/useApi";
import { Card, ResponsiveData, DemoBanner, Drawer, EmptyState, MetricCard, PageHeader, QueryState, SearchInput, SelectField, DemoTag, SeverityBadge } from "@/components/ui";
import { DependencyGraphCanvas } from "./DependencyGraphCanvas";
import type { Sbom, SbomComponent } from "@/types";
import { isDemoMode } from "@/lib/demo/mode";

const useSbom = (routeProjectId?: string) => {
  const { projectId: ctxPid } = useProject();
  const pid = routeProjectId ?? ctxPid;
  const fallback = useProjectQuery("sbom") as unknown as UseQueryResult<Sbom>;
  const custom = useQuery({
    queryKey: ["sbom", pid],
    queryFn: () => api.sbom.get(pid),
    enabled: !!routeProjectId,
  });
  return { pid, q: routeProjectId ? custom : fallback };
};

function PkgDrawer({ projectId, c, onClose }: { projectId: string; c?: SbomComponent; onClose: () => void }) {
  const demo = isDemoMode();
  const detailQ = useQuery({
    queryKey: ["sbom-component-detail", projectId, c?.id],
    queryFn: () => (api.sbom.componentDetail && c?.id ? api.sbom.componentDetail(projectId, c.id) : Promise.resolve(undefined)),
    enabled: !demo && !!c?.id && !!api.sbom.componentDetail,
    retry: 0,
  });

  const detail = detailQ.data;
  return (
    <Drawer open={!!c} onClose={onClose} title={c ? `${c.name}@${c.version}` : ""}>
      {c && (
        <div className="space-y-4 text-[13px]">
          <dl className="grid grid-cols-[135px_1fr] gap-2">
            <dt className="text-muted">Ecosystem</dt><dd>{c.ecosystem}</dd>
            <dt className="text-muted">Type</dt><dd>{c.dependencyType}{c.relationshipConfidence ? ` (${c.relationshipConfidence})` : ""}</dd>
            <dt className="text-muted">Depth / Parent</dt><dd>{c.dependencyDepth ?? "—"} · {c.parent ?? "—"}</dd>
            <dt className="text-muted">License</dt><dd>{c.license}{c.licenseSource ? ` (${c.licenseSource})` : ""}</dd>
            <dt className="text-muted">Vulnerabilities</dt><dd>{c.vulnerabilities}{demo ? " (mock)" : ""}</dd>
            <dt className="text-muted">Fix status</dt><dd>{c.fixStatus}</dd>
            {(detail?.purl ?? c.purl) && <><dt className="text-muted">PURL</dt><dd className="mono break-all text-[12px]">{detail?.purl ?? c.purl}</dd></>}
            {(detail?.cpe ?? c.cpe) && <><dt className="text-muted">CPE</dt><dd className="mono break-all text-[12px]">{detail?.cpe ?? c.cpe}</dd></>}
            {(detail?.bomRef ?? c.bomRef) && <><dt className="text-muted">BOM Ref</dt><dd className="mono break-all text-[12px]">{detail?.bomRef ?? c.bomRef}</dd></>}
            {(detail?.supplier ?? c.supplier) && <><dt className="text-muted">Supplier</dt><dd>{detail?.supplier ?? c.supplier}</dd></>}
          </dl>

          {!demo && detailQ.isLoading && <p className="text-muted">Loading component dependency path and correlated vulnerabilities…</p>}

          {detail?.shortestPathFromRoot && detail.shortestPathFromRoot.length > 0 && (
            <div>
              <div className="mb-1 text-[12px] font-medium">Shortest path from root</div>
              <div className="mono rounded-lg border border-line bg-elevated/60 p-2 text-[12px]">
                {detail.shortestPathFromRoot.join(" → ")}
              </div>
            </div>
          )}

          {detail?.hashes && detail.hashes.length > 0 && (
            <div>
              <div className="mb-1 text-[12px] font-medium">Hashes</div>
              <ul className="mono space-y-1 text-[11px] text-muted">{detail.hashes.map((h) => <li key={h} className="break-all">{h}</li>)}</ul>
            </div>
          )}

          {detail?.vulnerabilities && detail.vulnerabilities.length > 0 && (
            <div>
              <div className="mb-1 text-[12px] font-medium">Correlated findings ({detail.vulnerabilities.length})</div>
              <ul className="space-y-2">
                {detail.vulnerabilities.map((v) => (
                  <li key={v.findingId} className="rounded-lg border border-line p-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="mono font-medium">{v.cveId ?? v.title}</span>
                      <SeverityBadge severity={(v.severity as "CRITICAL") ?? "UNKNOWN"} />
                    </div>
                    <div className="mt-1 text-[12px] text-muted">
                      Fix: {v.fixedVersion ?? v.fixState ?? "None"} · Match: {v.matchMethod ?? "EXACT"} ({v.matchConfidence ?? "HIGH"})
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </Drawer>
  );
}

export function SbomPage() {
  const { projectId: routePid } = useParams();
  const { pid: projectId, q } = useSbom(routePid);
  const demo = isDemoMode();
  const [search, setSearch] = useState("");
  const [ecosystem, setEcosystem] = useState("All");
  const [versionFilter, setVersionFilter] = useState("");
  const [type, setType] = useState("All");
  const [license, setLicense] = useState("All");
  const [onlyVuln, setOnlyVuln] = useState(false);
  const [page, setPage] = useState(0);
  const [sel, setSel] = useState<SbomComponent>();
  const [selectedArtifactId, setSelectedArtifactId] = useState<string>("");
  const [dlErr, setDlErr] = useState<string>();
  const [downloading, setDownloading] = useState(false);

  const artifactsQ = useQuery({
    queryKey: ["sbom-artifacts", projectId],
    queryFn: () => (api.sbom.artifacts ? api.sbom.artifacts(projectId) : Promise.resolve([])),
    enabled: !demo && !!projectId && !!api.sbom.artifacts,
  });

  const licensesQ = useQuery({
    queryKey: ["sbom-licenses", projectId],
    queryFn: () => (api.sbom.licenses ? api.sbom.licenses(projectId) : Promise.resolve(undefined)),
    enabled: !demo && !!projectId && !!api.sbom.licenses,
  });

  const componentsQ = useQuery({
    queryKey: ["sbom-components", projectId, search, ecosystem, versionFilter, type, license, onlyVuln, page],
    queryFn: () =>
      api.sbom.components
        ? api.sbom.components(projectId, {
            search: search || undefined,
            ecosystem: ecosystem !== "All" ? ecosystem : undefined,
            version: versionFilter || undefined,
            dependencyType: type !== "All" ? type : undefined,
            license: license !== "All" ? license : undefined,
            vulnerableOnly: onlyVuln || undefined,
            page,
            size: 50,
          })
        : Promise.resolve({ items: [], totalCount: 0 }),
    enabled: !demo && !!projectId && !!api.sbom.components,
  });

  const activeArtifactId = selectedArtifactId || q.data?.artifactId || artifactsQ.data?.[0]?.id || "";

  const handleDownload = async () => {
    if (!api.sbom.downloadArtifact || !activeArtifactId) return;
    setDlErr(undefined);
    setDownloading(true);
    try {
      const { blob, filename } = await api.sbom.downloadArtifact(projectId, activeArtifactId);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (e) {
      setDlErr((e as Error).message);
    } finally {
      setDownloading(false);
    }
  };

  if (!demo && !projectId) {
    return (
      <>
        <PageHeader title="SBOM" />
        <EmptyState title="No SBOM generated yet" hint="Create a project and run a scan with SBOM enabled to generate CycloneDX component metadata." />
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="SBOM"
        actions={
          <>
            <DemoTag />
            <Link className="btn" to={`/app/projects/${projectId}/dependencies`}>Dependency graph</Link>
            <button
              className="btn btn-primary"
              disabled={demo || !activeArtifactId || downloading}
              aria-disabled={demo || !activeArtifactId || downloading}
              title={demo ? "Export is available when connected to the backend" : "Download stored CycloneDX JSON"}
              onClick={handleDownload}
            >
              {demo ? "Export CycloneDX JSON — after backend integration" : downloading ? "Downloading…" : "Export CycloneDX JSON"}
            </button>
          </>
        }
      />
      <DemoBanner>MOCK DATA — example component inventory, not generated from your project.</DemoBanner>
      {dlErr && <p role="alert" className="mb-3 rounded-lg border border-danger/40 bg-danger/10 p-2 text-[13px] text-danger">{dlErr}</p>}
      <QueryState
        q={q}
        isEmpty={(s) => !s.components.length}
        empty={<EmptyState title="No SBOM generated yet" hint="Run a scan with SBOM enabled on this project to generate CycloneDX component metadata." />}
      >
        {(s) => {
          const allEco = Array.from(new Set(s.components.map((c) => c.ecosystem).filter(Boolean)));
          const licDist = licensesQ.data?.distribution ?? Object.entries(
            s.components.reduce<Record<string, number>>((a, c) => ({ ...a, [c.license]: (a[c.license] ?? 0) + 1 }), {})
          ).map(([licenseName, count]) => ({ license: licenseName, componentCount: count, unknownLicense: licenseName === "Unknown" }));
          const licChart = licDist.map((x) => ({ license: x.license, count: x.componentCount }));

          const clientRows = s.components.filter(
            (c) =>
              (c.name.toLowerCase().includes(search.toLowerCase()) || (c.purl ?? "").toLowerCase().includes(search.toLowerCase())) &&
              (ecosystem === "All" || c.ecosystem === ecosystem) &&
              (!versionFilter || c.version.toLowerCase().includes(versionFilter.toLowerCase())) &&
              (type === "All" || c.dependencyType === type) &&
              (license === "All" || c.license === license) &&
              (!onlyVuln || c.vulnerabilities > 0)
          );

          const rows = !demo && componentsQ.data ? componentsQ.data.items : clientRows;
          const totalCount = !demo && componentsQ.data ? componentsQ.data.totalCount : clientRows.length;

          return (
            <div className="space-y-4">
              {!demo && (s.sha256Digest || (artifactsQ.data && artifactsQ.data.length > 0)) && (
                <Card className="p-3 text-[12px] text-muted">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex flex-wrap gap-x-5 gap-y-1">
                      <span>Format: <strong className="text-ink">{s.format} {s.specVersion ?? ""}</strong></span>
                      {s.serialNumber && <span>Serial: <span className="mono">{s.serialNumber}</span></span>}
                      {s.toolSummary && <span>Tool: <span className="mono">{s.toolSummary}</span></span>}
                      <span>Generated: <span className="mono">{s.generatedAt}</span></span>
                      {s.sha256Digest && <span>SHA-256: <span className="mono">{s.sha256Digest.slice(0, 16)}…</span></span>}
                    </div>
                    {artifactsQ.data && artifactsQ.data.length > 1 && (
                      <div className="flex items-center gap-2">
                        <label htmlFor="sbom-art" className="text-[12px]">Snapshot</label>
                        <select id="sbom-art" className="input h-8 text-[12px]" value={activeArtifactId} onChange={(e) => setSelectedArtifactId(e.target.value)}>
                          {artifactsQ.data.map((a) => (
                            <option key={a.id} value={a.id}>{a.generatedAt.slice(0, 19).replace("T", " ")} ({a.componentCount} pkgs)</option>
                          ))}
                        </select>
                      </div>
                    )}
                  </div>
                  {(s.incompleteGraph || (s.unmatchedVulnerabilityCount ?? 0) > 0) && (
                    <p className="mt-2 text-warning">
                      {s.incompleteGraph && "Dependency graph is partial (some relationships are marked unknown). "}
                      {(s.unmatchedVulnerabilityCount ?? 0) > 0 && `${s.unmatchedVulnerabilityCount} vulnerability finding(s) could not be unambiguously linked to a single SBOM component.`}
                    </p>
                  )}
                </Card>
              )}

              <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
                <MetricCard label="Components" value={s.componentCount ?? s.components.length} />
                <MetricCard label="Vulnerable" value={s.components.filter((c) => c.vulnerabilities > 0).length} tone="text-sev-high" />
                <MetricCard label="Direct" value={s.components.filter((c) => c.dependencyType === "direct").length} />
                <MetricCard label="Transitive" value={s.components.filter((c) => c.dependencyType === "transitive").length} />
                <MetricCard label="Unknown rel." value={s.components.filter((c) => c.dependencyType === "unknown").length} tone="text-warning" />
              </div>

              <Card>
                <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                  <h2 className="font-medium">License distribution</h2>
                  {licensesQ.data && (
                    <span className="text-[12px] text-muted">Unknown / missing license: {licensesQ.data.unknownLicenseCount}</span>
                  )}
                </div>
                <div className="h-40" role="img" aria-label="License distribution chart">
                  <ResponsiveContainer>
                    <BarChart data={licChart}>
                      <XAxis dataKey="license" stroke="rgb(var(--text-secondary))" fontSize={12} />
                      <YAxis allowDecimals={false} stroke="rgb(var(--text-secondary))" fontSize={12} />
                      <Tooltip contentStyle={{ background: "rgb(var(--bg-surface))", border: "1px solid rgb(var(--border))" }} />
                      <Bar dataKey="count" fill="rgb(var(--brand))" radius={[6, 6, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
                {licensesQ.data?.policyDisclaimer && (
                  <p className="mt-2 text-[11px] text-muted">{licensesQ.data.policyDisclaimer}</p>
                )}
              </Card>

              <div className="flex flex-wrap items-end gap-2">
                <SearchInput label="Search packages" value={search} onChange={(v) => { setSearch(v); setPage(0); }} />
                {!demo && (
                  <>
                    <div className="w-36"><SelectField id="eco" label="Ecosystem" value={ecosystem} onChange={(v) => { setEcosystem(v); setPage(0); }} options={["All", ...allEco]} /></div>
                    <div className="w-32"><label htmlFor="ver" className="text-[13px] font-medium">Version</label><input id="ver" className="input mt-1" placeholder="e.g. 2.14" value={versionFilter} onChange={(e) => { setVersionFilter(e.target.value); setPage(0); }} /></div>
                  </>
                )}
                <div className="w-40"><SelectField id="dt" label="Dependency type" value={type} onChange={(v) => { setType(v); setPage(0); }} options={["All", "direct", "transitive", "unknown"]} /></div>
                <div className="w-40"><SelectField id="lic" label="License" value={license} onChange={(v) => { setLicense(v); setPage(0); }} options={["All", ...licDist.map((l) => l.license)]} /></div>
                <label className="flex items-center gap-2 pb-2 text-[13px]">
                  <input type="checkbox" checked={onlyVuln} onChange={(e) => { setOnlyVuln(e.target.checked); setPage(0); }} />
                  Vulnerable only
                </label>
              </div>

              {rows.length === 0 ? (
                <EmptyState title="No results" hint="Adjust search or dependency filters to inspect matching components." />
              ) : (
                <ResponsiveData
                  caption="Components"
                  cardTitle={(c) => <span className="mono">{c.name}@{c.version}</span>}
                  rows={rows}
                  rowKey={(c) => c.id ?? `${c.name}@${c.version}@${c.ecosystem}`}
                  onRowClick={setSel}
                  columns={[
                    { key: "n", header: "Package", sort: (c) => c.name, render: (c) => <span className="mono">{c.name}</span> },
                    { key: "v", header: "Version", render: (c) => <span className="mono">{c.version}</span> },
                    { key: "e", header: "Ecosystem", render: (c) => c.ecosystem },
                    { key: "d", header: "Type", render: (c) => c.dependencyType },
                    { key: "l", header: "License", render: (c) => c.license },
                    { key: "x", header: "Vulns", sort: (c) => c.vulnerabilities, render: (c) => c.vulnerabilities },
                    { key: "f", header: "Fix status", render: (c) => c.fixStatus },
                  ]}
                />
              )}

              {!demo && totalCount > 50 && (
                <div className="flex items-center justify-between text-[12px] text-muted">
                  <span>Showing {rows.length} of {totalCount} components (page {page + 1})</span>
                  <div className="flex gap-2">
                    <button className="btn h-8" disabled={page === 0} onClick={() => setPage((p) => Math.max(0, p - 1))}>Previous</button>
                    <button className="btn h-8" disabled={(page + 1) * 50 >= totalCount} onClick={() => setPage((p) => p + 1)}>Next</button>
                  </div>
                </div>
              )}

              <PkgDrawer projectId={projectId} c={sel} onClose={() => setSel(undefined)} />
            </div>
          );
        }}
      </QueryState>
    </>
  );
}

export function DependenciesPage() {
  const { projectId: routePid } = useParams();
  const { projectId: ctxPid } = useProject();
  const projectId = routePid ?? ctxPid;
  const demo = isDemoMode();
  const [search, setSearch] = useState("");
  const [onlyVuln, setOnlyVuln] = useState(false);
  const [selectedId, setSelectedId] = useState<string>();

  const graphQ = useQuery({
    queryKey: ["dependency-graph", projectId, onlyVuln, search],
    queryFn: () =>
      api.sbom.dependencyGraph
        ? api.sbom.dependencyGraph(projectId, { onlyVulnerable: onlyVuln || undefined, search: search || undefined, maxNodes: 120 })
        : Promise.reject(new Error("Dependency graph adapter unavailable")),
    enabled: !!projectId,
  });

  if (!demo && !projectId) {
    return (
      <>
        <PageHeader title="Software Dependency Graph" />
        <EmptyState title="No dependency graph available yet" hint="Create a project and run a scan with SBOM enabled to inspect package relationships." />
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Software Dependency Graph"
        subtitle="SBOM package relationships, direct vs transitive depth, cycles, and vulnerability propagation paths"
        actions={<><DemoTag /><Link className="btn" to={`/app/projects/${projectId}/sbom`}>View SBOM Table</Link></>}
      />
      <DemoBanner>MOCK DATA — example software dependency graph.</DemoBanner>

      <div className="mb-3 flex flex-wrap items-end gap-3">
        <SearchInput label="Filter dependency nodes" value={search} onChange={setSearch} />
        <label className="flex items-center gap-2 pb-2 text-[13px]">
          <input type="checkbox" checked={onlyVuln} onChange={(e) => setOnlyVuln(e.target.checked)} />
          Vulnerable packages &amp; paths only
        </label>
      </div>

      <QueryState
        q={graphQ}
        isEmpty={(g) => !g.nodes.length}
        empty={<EmptyState title="No dependency graph available yet" hint="Run a scan with SBOM enabled to inspect package relationships." />}
      >
        {(g) => {
          const selected = g.nodes.find((n) => n.id === selectedId) ?? g.nodes[0];
          return (
            <div className="space-y-4">
              {(g.incompleteGraph || g.hasCycles || g.truncated || g.limitationsNote) && (
                <div role="note" className="rounded-xl border border-warning/40 bg-warning/10 p-3 text-[13px] text-warning">
                  {g.hasCycles && <span className="mr-2 font-medium">Cycles detected in SBOM graph (resolved safely via cycle-aware BFS).</span>}
                  {g.incompleteGraph && <span className="mr-2">Incomplete dependency edges — some packages have unknown relationship depth.</span>}
                  {g.truncated && <span className="mr-2">Displayed {g.displayedNodes} of {g.totalComponents} total components.</span>}
                  {g.limitationsNote && <span>{g.limitationsNote}</span>}
                </div>
              )}

              <div className="grid gap-4 lg:grid-cols-3">
                <Card className="lg:col-span-2">
                  <DependencyGraphCanvas
                    graph={g}
                    selectedId={selected?.id}
                    onSelectNode={setSelectedId}
                    highlightedPath={selected?.shortestPathFromRoot}
                  />
                </Card>
                <Card className="space-y-3">
                  <h2 className="font-medium">Selected Component</h2>
                  {selected ? (
                    <dl className="grid grid-cols-[110px_1fr] gap-2 text-[13px]">
                      <dt className="text-muted">Package</dt><dd className="mono">{selected.name}@{selected.version}</dd>
                      <dt className="text-muted">Ecosystem</dt><dd>{selected.ecosystem}</dd>
                      <dt className="text-muted">Relationship</dt><dd>{selected.dependencyType}</dd>
                      <dt className="text-muted">Depth</dt><dd>{selected.depth ?? "Unknown"}</dd>
                      <dt className="text-muted">License</dt><dd>{selected.license}</dd>
                      <dt className="text-muted">Shared dep</dt><dd>{selected.sharedDependency ? "Yes (multiple parents)" : "No"}</dd>
                      <dt className="text-muted">Vulns</dt><dd className={selected.vulnerabilities > 0 ? "font-semibold text-sev-critical" : ""}>{selected.vulnerabilities}</dd>
                      <dt className="text-muted">Fix status</dt><dd>{selected.fixStatus ?? "—"}</dd>
                    </dl>
                  ) : (
                    <p className="text-[13px] text-muted">Click a node in the graph or list below to inspect dependency paths.</p>
                  )}
                  {selected?.shortestPathFromRoot && selected.shortestPathFromRoot.length > 0 && (
                    <div>
                      <div className="mb-1 text-[12px] text-muted">Shortest path from root</div>
                      <div className="mono rounded-lg border border-line bg-elevated/60 p-2 text-[12px]">
                        {selected.shortestPathFromRoot.join(" → ")}
                      </div>
                    </div>
                  )}
                </Card>
              </div>

              <Card>
                <h2 className="mb-2 font-medium">Graph Nodes ({g.nodes.length})</h2>
                <div className="flex flex-wrap gap-2">
                  {g.nodes.map((n) => (
                    <button
                      key={n.id}
                      type="button"
                      onClick={() => setSelectedId(n.id)}
                      className={`btn h-8 text-[12px] ${selected?.id === n.id ? "border-brand text-brand" : ""}`}
                    >
                      <span className="mono">{n.name}@{n.version}</span>
                      {n.vulnerabilities > 0 && <span className="ml-1.5 text-sev-critical">({n.vulnerabilities})</span>}
                    </button>
                  ))}
                </div>
              </Card>
            </div>
          );
        }}
      </QueryState>
    </>
  );
}
