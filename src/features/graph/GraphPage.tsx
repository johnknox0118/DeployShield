import { useRef, useState } from "react";
import type { Core } from "cytoscape";
import type { UseQueryResult } from "@tanstack/react-query";
import { Maximize2, RotateCcw, Scan, ZoomIn, ZoomOut } from "lucide-react";
import { useProjectQuery } from "@/hooks/useApi";
import { GraphCanvas, type GraphMode } from "@/components/graph/GraphCanvas";
import { DataTable, DemoBanner, DemoTag, Drawer, PageHeader, QueryState, SearchInput, cx } from "@/components/ui";
import { BackendSecurityGraphView } from "@/features/graph/BackendSecurityGraphView";
import type { SecurityGraph } from "@/types";
import { isDemoMode } from "@/lib/demo/mode";

const LEGEND = [["internet", "● circle"], ["endpoint", "▭ rounded rect"], ["service", "⬡ hexagon"], ["container", "⬔ tag"], ["dependency", "◆ diamond"], ["secret", "★ star"], ["identity", "▲ triangle"], ["database", "▥ barrel"], ["file", "▮ rectangle"], ["finding", "⯃ octagon"]];
const TYPES = LEGEND.map(([t]) => t); const RISKS = ["critical", "high", "medium", "low", "none"]; const MODES: GraphMode[] = ["Topology", "Risk Path", "Dependency", "Exposure"];
const WHY: Record<string, string> = { critical: "Critical risk: reachable from the internet through the connections listed below.", high: "High risk: sensitive asset or elevated privilege with a connection path.", medium: "Medium risk: limited exposure.", low: "Low risk: no direct exposure.", none: "No risk attributed to this node." };

function Toggle({ label, on, set }: { label: string; on: boolean; set: (v: boolean) => void }) {
  return <button type="button" aria-pressed={on} onClick={() => set(!on)} className={cx("rounded-md border px-2 py-1 text-[12px]", on ? "border-brand bg-brand/10 text-brand" : "border-line text-muted")}>{label}</button>;
}
export function GraphPage() {
  if (!isDemoMode()) {
    return <BackendSecurityGraphView />;
  }
  return <DemoGraphPage />;
}

function DemoGraphPage() {
  const q = useProjectQuery("graph") as unknown as UseQueryResult<SecurityGraph>;
  const [sel, setSel] = useState<string | null>(null); const [focus, setFocus] = useState<string | null>(null); const [full, setFull] = useState(false);
  const [mode, setMode] = useState<GraphMode>("Topology"); const [search, setSearch] = useState(""); const [types, setTypes] = useState<string[]>(TYPES); const [risks, setRisks] = useState<string[]>(RISKS);
  const cy = useRef<Core | null>(null);
  const flip = (list: string[], set: (l: string[]) => void) => (v: string, on: boolean) => set(on ? [...list, v] : list.filter((x) => x !== v));
  const reset = () => { setMode("Topology"); setSearch(""); setTypes(TYPES); setRisks(RISKS); setFocus(null); setSel(null); cy.current?.fit(undefined, 30); };
  return (
    <>
      <PageHeader title="Security graph" subtitle="Relationships between exposure, assets, dependencies and findings" actions={<DemoTag />} />
      <DemoBanner>Mock topology — illustrative relationships, not discovered from your environment.</DemoBanner>
      <QueryState q={q} isEmpty={(g) => !g.nodes.length}>{(g) => {
        const node = g.nodes.find((n) => n.id === sel); const label = (id: string) => g.nodes.find((n) => n.id === id)?.label ?? id; const risk = (id: string) => g.nodes.find((n) => n.id === id)?.risk ?? "none";
        const rels = g.edges.map((e) => ({ id: e.id, source: label(e.source), rel: e.type, target: label(e.target), risk: risk(e.target) }));
        return (
          <div className={cx("flex flex-col gap-2", full && "fixed inset-0 z-40 overflow-y-auto bg-app p-3")}>
            <div className="glass space-y-2 rounded-xl p-3">
              <div className="flex flex-wrap items-center gap-2">
                <div role="group" aria-label="Graph mode" className="flex gap-1">{MODES.map((m) => <button key={m} aria-pressed={mode === m} onClick={() => setMode(m)} className={cx("rounded-md border px-2 py-1 text-[12px]", mode === m ? "border-brand bg-brand/10 text-brand" : "border-line text-muted")}>{m}</button>)}</div>
                <SearchInput label="Search nodes" value={search} onChange={setSearch} />
                <button className="btn px-2" aria-label="Zoom in" onClick={() => cy.current?.zoom(cy.current.zoom() * 1.25)}><ZoomIn size={16} /></button>
                <button className="btn px-2" aria-label="Zoom out" onClick={() => cy.current?.zoom(cy.current.zoom() * 0.8)}><ZoomOut size={16} /></button>
                <button className="btn px-2" aria-label="Fit to screen" onClick={() => cy.current?.fit(undefined, 30)}><Scan size={16} /></button>
                <button className="btn px-2" aria-label="Reset graph" onClick={reset}><RotateCcw size={16} /></button>
                <button className="btn px-2" aria-label={full ? "Exit full screen" : "Full screen"} onClick={() => setFull(!full)}><Maximize2 size={16} /></button>
                {sel && <><button className="btn" onClick={() => setFocus(focus ? null : sel)}>{focus ? "Clear focus" : "Focus & highlight neighbors"}</button><button className="btn" onClick={() => cy.current?.fit(cy.current.getElementById(sel), 80)}>Fit selected</button></>}
              </div>
              <div className="flex flex-wrap gap-1" role="group" aria-label="Node type filter">{TYPES.map((t) => <Toggle key={t} label={t} on={types.includes(t)} set={(v) => flip(types, setTypes)(t, v)} />)}</div>
              <div className="flex flex-wrap gap-1" role="group" aria-label="Risk filter">{RISKS.map((r) => <Toggle key={r} label={r} on={risks.includes(r)} set={(v) => flip(risks, setRisks)(r, v)} />)}</div>
            </div>
            <div className="glass-strong overflow-hidden rounded-ds" style={{ height: full ? "60vh" : 520 }}><GraphCanvas graph={g} onSelect={setSel} mode={mode} search={search} types={types} risks={risks} focusId={focus} cyRef={cy} /></div>
            <details className="glass rounded-ds p-3"><summary className="cursor-pointer font-medium">Legend</summary>
              <div className="mt-2 grid gap-1 text-[12px] sm:grid-cols-2 lg:grid-cols-5">{LEGEND.map(([t, s]) => <div key={t}><span className="text-muted">{t}:</span> {s}</div>)}</div>
              <p className="mt-2 text-[12px] text-muted">Border colour and weight show risk: critical (double border), high, medium, low. Risk is also available as text in the table below.</p></details>
            <section className="glass-strong rounded-ds p-3"><h2 className="mb-2 font-medium">Relationships (readable fallback)</h2>
              <DataTable caption="Graph relationships" pageSize={6} rows={rels} rowKey={(r) => r.id} columns={[{ key: "s", header: "Source", render: (r) => <span className="mono">{r.source}</span> }, { key: "r", header: "Relationship", render: (r) => r.rel }, { key: "t", header: "Target", render: (r) => <span className="mono">{r.target}</span> }, { key: "k", header: "Risk", sort: (r) => r.risk, render: (r) => r.risk }]} />
              <ul className="mt-3 flex flex-wrap gap-1" aria-label="Select a node">{g.nodes.map((n) => <li key={n.id}><button className="btn h-7" onClick={() => setSel(n.id)}>{n.label} ({n.risk})</button></li>)}</ul></section>
            <Drawer open={!!node} onClose={() => setSel(null)} title={node?.label ?? ""}>{node && <div className="space-y-3"><DemoTag />
              <dl className="grid grid-cols-[100px_1fr] gap-2"><dt className="text-muted">Type</dt><dd>{node.type}</dd><dt className="text-muted">Risk</dt><dd>{node.risk}</dd><dt className="text-muted">Detail</dt><dd>{node.detail ?? "—"}</dd></dl>
              <div className="rounded-lg border border-line bg-elevated p-3"><h3 className="font-medium">Why is this risky?</h3><p className="mt-1 text-[13px] text-muted">{WHY[node.risk]} {isDemoMode() ? "(Illustrative explanation from mock data.)" : ""}</p></div>
              <h3 className="font-medium">Connections</h3><ul className="mono">{g.edges.filter((e) => e.source === node.id || e.target === node.id).map((e) => <li key={e.id}>{label(e.source)} —{e.type}→ {label(e.target)}</li>)}</ul></div>}</Drawer>
          </div>
        );
      }}</QueryState>
    </>
  );
}
