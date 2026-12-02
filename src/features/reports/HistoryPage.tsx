import { useState } from "react";
import type { UseQueryResult } from "@tanstack/react-query";
import { useProjectQuery } from "@/hooks/useApi";
import { Card, DemoBanner, GateBadge, PageHeader, QueryState, RiskScore, SelectField } from "@/components/ui";
import type { VersionEntry } from "@/types";

export function HistoryPage() {
  const q = useProjectQuery("history") as unknown as UseQueryResult<VersionEntry[]>; const [a, setA] = useState("v1.1"); const [b, setB] = useState("v1.2");
  return <><PageHeader title="Version history" /><DemoBanner>MOCK DATA — example version timeline.</DemoBanner>
    <QueryState q={q} isEmpty={(h) => !h.length}>{(h) => { const va = h.find((x) => x.version === a), vb = h.find((x) => x.version === b); return <div className="space-y-4">
      <ol className="space-y-2 border-l border-line pl-4">{h.map((v) => <li key={v.version}><div className="flex flex-wrap items-center gap-3"><b>{v.version}</b><span className="text-muted">{v.scanDate}</span>Risk <RiskScore value={v.riskScore} /><span>Critical {v.critical}</span><GateBadge result={v.gate} /></div></li>)}</ol>
      <Card><h2 className="mb-2 font-medium">Compare versions</h2><div className="mb-3 flex gap-2"><div className="w-32"><SelectField id="ca" label="From" value={a} onChange={setA} options={h.map((x) => x.version)} /></div><div className="w-32"><SelectField id="cb" label="To" value={b} onChange={setB} options={h.map((x) => x.version)} /></div></div>
        {va && vb && <dl className="grid gap-2 text-[13px] sm:grid-cols-2"><div><dt className="text-muted">Risk score change</dt><dd className="mono">{va.riskScore} → {vb.riskScore} ({vb.riskScore - va.riskScore >= 0 ? "+" : ""}{vb.riskScore - va.riskScore})</dd></div><div><dt className="text-muted">Gate</dt><dd>{va.gate} → {vb.gate}</dd></div><div><dt className="text-muted">New findings</dt><dd className="mono">{vb.newFindings.join(", ") || "none"}</dd></div><div><dt className="text-muted">Resolved findings</dt><dd className="mono">{vb.resolved.join(", ") || "none"}</dd></div><div className="sm:col-span-2"><dt className="text-muted">Policy regressions</dt><dd>{vb.regressions.join("; ") || "none"}</dd></div></dl>}</Card></div>; }}</QueryState></>;
}
