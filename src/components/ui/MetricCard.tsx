import { type ReactNode } from "react";
import { cx } from "./cx";
import { AnimatedNumber } from "@/components/motion/AnimatedNumber";

export function MetricCard({ label, value, tone, hint }: { label: string; value: ReactNode; tone?: string; hint?: string }) {
  return <div className="card glass-hover p-4"><div className="text-[12px] text-muted">{label}</div><div className={cx("mt-1 text-[30px] font-semibold leading-none", tone)}>{typeof value === "number" ? <AnimatedNumber value={value} /> : value}</div>{hint && <div className="mt-2 text-[12px] text-muted">{hint}</div>}</div>;
}
