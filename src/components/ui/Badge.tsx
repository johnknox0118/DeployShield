import { AlertTriangle, CheckCircle2, XCircle } from "lucide-react";
import type { GateResult, Severity, FindingStatus } from "@/types";
import { cx } from "./cx";

/* Severity: colour + icon + text (colour-independent) */
const SEV: Record<Severity, { cls: string; icon: string }> = {
  CRITICAL: { cls: "bg-sev-critical/15 text-sev-critical border-sev-critical/40", icon: "◆" },
  HIGH: { cls: "bg-sev-high/15 text-sev-high border-sev-high/40", icon: "▲" },
  MEDIUM: { cls: "bg-sev-medium/15 text-sev-medium border-sev-medium/40", icon: "●" },
  LOW: { cls: "bg-sev-low/15 text-sev-low border-sev-low/40", icon: "▼" },
  INFO: { cls: "bg-info/15 text-info border-info/40", icon: "i" },
  UNKNOWN: { cls: "bg-elevated text-muted border-line", icon: "?" },
};
export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = SEV[severity];
  return <span className={cx("inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[12px] font-medium", s.cls)}><span aria-hidden>{s.icon}</span>{severity[0] + severity.slice(1).toLowerCase()}</span>;
}
export function StatusBadge({ status }: { status: FindingStatus | string }) {
  const tone =
    status === "OPEN" ? "text-warning border-warning/40" :
    status === "UNDER_REVIEW" ? "text-info border-info/40" :
    status === "REVIEWED" ? "text-brand border-brand/40" :
    status === "RESOLVED" ? "text-success border-success/40" : "text-muted border-line";
  return <span className={cx("inline-flex rounded-md border px-2 py-0.5 text-[12px]", tone)}>{status.replace(/_/g, " ")}</span>;
}
export function GateBadge({ result }: { result: GateResult }) {
  const m = { PASS: ["text-success border-success/40 bg-success/10", CheckCircle2], WARN: ["text-warning border-warning/40 bg-warning/10", AlertTriangle], FAIL: ["text-danger border-danger/40 bg-danger/10", XCircle] } as const;
  const [cls, Icon] = m[result];
  return <span className={cx("inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[12px] font-semibold", cls)}><Icon size={13} aria-hidden />{result}</span>;
}
export function RiskScore({ value }: { value: number }) {
  const tone = value >= 75 ? "text-sev-critical" : value >= 50 ? "text-sev-high" : value >= 30 ? "text-sev-medium" : "text-sev-low";
  return <span className={cx("mono font-semibold", tone)} title="Illustrative score — frontend demo only">{value}</span>;
}

