import { type ReactNode } from "react";
import { Info } from "lucide-react";
import { isDemoMode } from "@/lib/demo/mode";

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
      <div><h1 className="text-[22px] font-semibold">{title}</h1>{subtitle && <p className="mt-1 text-muted">{subtitle}</p>}</div>
      <div className="flex flex-wrap gap-2">{actions}</div>
    </div>
  );
}
export const DemoTag = ({ text = "DEMO DATA" }: { text?: string }) => !isDemoMode() ? null : <span className="inline-flex items-center rounded-md border border-info/40 bg-info/10 px-2 py-0.5 text-[11px] font-semibold text-info">{text}</span>;
/** Shown only while the mock adapter is active. */
export function DemoBanner({ children }: { children: ReactNode }) {
  if (!isDemoMode()) return null;
  return <div role="note" className="mb-4 flex items-start gap-2 rounded-lg border border-info/40 bg-info/10 px-3 py-2 text-[13px] text-info"><Info size={16} className="mt-0.5 shrink-0" aria-hidden /><div>{children}</div></div>;
}

