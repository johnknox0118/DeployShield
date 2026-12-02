import type { UseQueryResult } from "@tanstack/react-query";
import { useProjectQuery } from "@/hooks/useApi";
import { Card, DemoBanner, PageHeader, QueryState, DemoTag } from "@/components/ui";
import type { RiskFactors } from "@/types";
import { isDemoMode } from "@/lib/demo/mode";

const FACTORS: [keyof RiskFactors, string][] = [["exposure", "Exposure contribution"], ["privilege", "Privilege contribution"], ["sensitivity", "Sensitivity contribution"], ["environment", "Environment contribution"], ["fixAvailability", "Fix availability"], ["policyImportance", "Policy contribution"]];
const Bar = ({ label, v }: { label: string; v: number }) => <div><div className="flex justify-between text-[12px]"><span>{label}</span><span className="mono">{v}</span></div><div className="h-1.5 rounded bg-elevated" role="img" aria-label={`${label}: ${v} of 100`}><div className="h-1.5 rounded bg-info transition-[width] duration-300" style={{ width: `${v}%` }} /></div></div>;
export function RiskPage() {
  const q = useProjectQuery("risk") as unknown as UseQueryResult<RiskFactors[]>;
  return <><PageHeader title="Contextual risk" subtitle="How context changes base severity" actions={<DemoTag />} /><DemoBanner>Illustrative frontend score — frontend demo only. This is not an AI model and not a measured result.</DemoBanner>
    <QueryState q={q} isEmpty={(i) => !i.length}>{(items) => <div className="grid gap-3 lg:grid-cols-2">{items.map((r) => { const delta = r.contextualRisk - r.baseRisk; return <Card key={r.findingId}><h2 className="font-medium">{r.title}</h2><div className="mono text-muted">{r.findingId}</div>
      <div className="my-3 flex flex-wrap gap-6"><div><div className="text-[12px] text-muted">Base risk</div><div className="text-[28px] font-semibold">{r.baseRisk}</div></div><div><div className="text-[12px] text-muted">Contextual risk</div><div className="text-[28px] font-semibold text-sev-high">{r.contextualRisk}</div></div><div><div className="text-[12px] text-muted">Risk delta</div><div className={`text-[28px] font-semibold ${delta >= 0 ? "text-sev-critical" : "text-success"}`}>{delta >= 0 ? "▲ +" : "▼ "}{delta}</div></div></div>
      <div className="space-y-2">{FACTORS.map(([k, l]) => <Bar key={k} label={l} v={r[k] as number} />)}</div>
      <p className="mt-3 text-[13px] text-muted">{r.explanation}</p><p className="mt-1 text-[11px] text-info">Final contextual score: {r.contextualRisk}{isDemoMode() ? " — illustrative frontend score." : ""}</p></Card>; })}</div>}</QueryState></>;
}
