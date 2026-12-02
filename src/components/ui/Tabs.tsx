import { useRef, type ReactNode } from "react";
import { cx } from "./cx";
const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-");
const base = (tabs: string[]) => `tabs-${tabs.map(slug).join("_")}`;
/** ARIA tabs: role=tab + aria-selected + aria-controls, arrow-key navigation. Pair with <TabPanel>. */
export function Tabs({ tabs, value, onChange }: { tabs: string[]; value: string; onChange: (t: string) => void }) {
  const refs = useRef<(HTMLButtonElement | null)[]>([]); const b = base(tabs);
  const move = (i: number, d: number) => { const n = (i + d + tabs.length) % tabs.length; onChange(tabs[n]); refs.current[n]?.focus(); };
  return (
    <div role="tablist" className="mb-4 flex gap-1 overflow-x-auto border-b border-line">
      {tabs.map((t, i) => (
        <button key={t} ref={(el) => { refs.current[i] = el; }} role="tab" id={`${b}-tab-${slug(t)}`} aria-selected={value === t} aria-controls={`${b}-panel`} tabIndex={value === t ? 0 : -1}
          onKeyDown={(e) => { if (e.key === "ArrowRight") move(i, 1); if (e.key === "ArrowLeft") move(i, -1); if (e.key === "Home") { e.preventDefault(); move(i, -i); } if (e.key === "End") { e.preventDefault(); move(i, tabs.length - 1 - i); } }} onClick={() => onChange(t)}
          className={cx("whitespace-nowrap border-b-2 px-3 py-2 text-[13px]", value === t ? "border-brand text-fg" : "border-transparent text-muted hover:text-fg")}>{t}</button>
      ))}
    </div>
  );
}
/** The panel for the active tab. Pass the same `tabs` array given to <Tabs> so ids line up. */
export function TabPanel({ tabs, value, children, className }: { tabs: string[]; value: string; children: ReactNode; className?: string }) {
  const b = base(tabs);
  return <div role="tabpanel" id={`${b}-panel`} aria-labelledby={`${b}-tab-${slug(value)}`} tabIndex={0} className={className}>{children}</div>;
}
