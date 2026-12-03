import { useState } from "react";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { UseQueryResult } from "@tanstack/react-query";
import { useProjectQuery } from "@/hooks/useApi";
import { Card, ResponsiveData, DemoBanner, Drawer, EmptyState, MetricCard, PageHeader, QueryState, SearchInput, SelectField, DemoTag } from "@/components/ui";
import type { Sbom, SbomComponent } from "@/types";
import { isDemoMode } from "@/lib/demo/mode";

const useSbom = () => useProjectQuery("sbom") as unknown as UseQueryResult<Sbom>;

function Tree({ items, parent, sel }: { items: SbomComponent[]; parent?: string; sel: (c: SbomComponent) => void }) {
  const kids = items.filter((c) => (parent ? c.parent === parent : c.dependencyType === "direct"));
  if (!kids.length) return null;
  return (
    <ul className={parent ? "ml-5 border-l border-line pl-3" : ""}>
      {kids.map((c) => (
        <li key={`${c.name}@${c.version}@${c.ecosystem}`} className="py-0.5">
          <button className="mono hover:text-brand" onClick={() => sel(c)}>{c.name}@{c.version}</button>
          {c.vulnerabilities > 0 && (
            <span className="ml-2 text-sev-high">▲ {c.vulnerabilities} vuln{isDemoMode() ? " (mock)" : ""}</span>
          )}
          <Tree items={items} parent={c.name} sel={sel} />
        </li>
      ))}
    </ul>
  );
}

function PkgDrawer({ c, onClose }: { c?: SbomComponent; onClose: () => void }) {
  return (
    <Drawer open={!!c} onClose={onClose} title={c ? `${c.name}@${c.version}` : ""}>
      {c && (
        <dl className="grid grid-cols-[120px_1fr] gap-2">
          <dt className="text-muted">Ecosystem</dt><dd>{c.ecosystem}</dd>
          <dt className="text-muted">Type</dt><dd>{c.dependencyType}</dd>
          <dt className="text-muted">Parent</dt><dd>{c.parent ?? "—"}</dd>
          <dt className="text-muted">License</dt><dd>{c.license}</dd>
          <dt className="text-muted">Vulnerabilities</dt><dd>{c.vulnerabilities}{isDemoMode() ? " (mock)" : ""}</dd>
          <dt className="text-muted">Fix</dt><dd>{c.fixStatus}</dd>
        </dl>
      )}
    </Drawer>
  );
}

export function SbomPage() {
  const q = useSbom();
  const [search, setSearch] = useState("");
  const [type, setType] = useState("All");
  const [license, setLicense] = useState("All");
  const [sel, setSel] = useState<SbomComponent>();

  return (
    <>
      <PageHeader
        title="SBOM"
        actions={
          <>
            <DemoTag />
            <button className="btn" disabled aria-disabled title="Export is available in Phase 5">
              {isDemoMode() ? "Export CycloneDX JSON — after backend integration" : "Export CycloneDX JSON (Phase 5)"}
            </button>
          </>
        }
      />
      <DemoBanner>MOCK DATA — example component inventory, not generated from your project.</DemoBanner>
      <QueryState
        q={q}
        isEmpty={(s) => !s.components.length}
        empty={<EmptyState title="No SBOM generated yet" hint="Run a scan with SBOM enabled on this project to generate CycloneDX component metadata." />}
      >
        {(s) => {
          const lic = Object.entries(
            s.components.reduce<Record<string, number>>((a, c) => ({ ...a, [c.license]: (a[c.license] ?? 0) + 1 }), {})
          ).map(([licenseName, count]) => ({ license: licenseName, count }));
          const rows = s.components.filter(
            (c) =>
              c.name.toLowerCase().includes(search.toLowerCase()) &&
              (type === "All" || c.dependencyType === type) &&
              (license === "All" || c.license === license)
          );
          return (
            <div className="space-y-4">
              {s.sha256Digest && (
                <Card className="p-3 text-[12px] text-muted">
                  <div className="flex flex-wrap gap-x-6 gap-y-1">
                    <span>Format: <strong className="text-ink">{s.format} {s.specVersion ?? ""}</strong></span>
                    <span>Generated: <span className="mono">{s.generatedAt}</span></span>
                    <span>Scanner: <span className="mono">{s.scannerVersion ?? "Trivy"}</span></span>
                    <span>SHA-256: <span className="mono">{s.sha256Digest.slice(0, 16)}…</span></span>
                  </div>
                </Card>
              )}
              <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
                <MetricCard label="Components" value={s.components.length} />
                <MetricCard label="Vulnerable" value={s.components.filter((c) => c.vulnerabilities > 0).length} tone="text-sev-high" />
                <MetricCard label="Direct" value={s.components.filter((c) => c.dependencyType === "direct").length} />
                <MetricCard label="Transitive" value={s.components.filter((c) => c.dependencyType === "transitive").length} />
              </div>
              <Card>
                <h2 className="mb-2 font-medium">License distribution</h2>
                <div className="h-40" role="img" aria-label="License distribution chart">
                  <ResponsiveContainer>
                    <BarChart data={lic}>
                      <XAxis dataKey="license" stroke="rgb(var(--text-secondary))" fontSize={12} />
                      <YAxis allowDecimals={false} stroke="rgb(var(--text-secondary))" fontSize={12} />
                      <Tooltip contentStyle={{ background: "rgb(var(--bg-surface))", border: "1px solid rgb(var(--border))" }} />
                      <Bar dataKey="count" fill="rgb(var(--brand))" radius={[6, 6, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </Card>
              <div className="flex flex-wrap items-end gap-2">
                <SearchInput label="Search packages" value={search} onChange={setSearch} />
                <div className="w-40"><SelectField id="dt" label="Dependency type" value={type} onChange={setType} options={["All", "direct", "transitive"]} /></div>
                <div className="w-40"><SelectField id="lic" label="License" value={license} onChange={setLicense} options={["All", ...lic.map((l) => l.license)]} /></div>
              </div>
              <ResponsiveData
                caption="Components"
                cardTitle={(c) => <span className="mono">{c.name}@{c.version}</span>}
                rows={rows}
                rowKey={(c) => `${c.name}@${c.version}@${c.ecosystem}`}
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
              <Card>
                <h2 className="mb-2 font-medium">Dependency tree</h2>
                <Tree items={s.components} sel={setSel} />
              </Card>
              <PkgDrawer c={sel} onClose={() => setSel(undefined)} />
            </div>
          );
        }}
      </QueryState>
    </>
  );
}

export function DependenciesPage() {
  const q = useSbom();
  const [sel, setSel] = useState<SbomComponent>();
  const [onlyVuln, setOnlyVuln] = useState(false);

  return (
    <>
      <PageHeader title="Dependencies" actions={<DemoTag />} />
      <DemoBanner>MOCK DATA — example dependency paths.</DemoBanner>
      <label className="mb-3 flex items-center gap-2 text-[13px]">
        <input type="checkbox" checked={onlyVuln} onChange={(e) => setOnlyVuln(e.target.checked)} />
        Highlight vulnerable packages only
      </label>
      <QueryState
        q={q}
        isEmpty={(s) => !s.components.length}
        empty={<EmptyState title="No dependency tree available yet" hint="Run a scan with SBOM enabled to inspect dependencies." />}
      >
        {(s) => (
          <Card>
            <Tree
              items={onlyVuln ? s.components.filter((c) => c.vulnerabilities || s.components.some((k) => k.parent === c.name && k.vulnerabilities)) : s.components}
              sel={setSel}
            />
            <PkgDrawer c={sel} onClose={() => setSel(undefined)} />
          </Card>
        )}
      </QueryState>
    </>
  );
}
