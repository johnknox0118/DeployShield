import { type ReactNode } from "react";
import { Loader2 } from "lucide-react";
import { cx } from "./cx";

/* Form controls */
export function FormField({ label, error, id, children, hint }: { label: string; error?: string; id: string; children: ReactNode; hint?: string }) {
  return <div className="space-y-1"><label htmlFor={id} className="text-[13px] font-medium">{label}</label>{children}{hint && <p className="text-[12px] text-muted">{hint}</p>}{error && <p id={`${id}-err`} className="text-[12px] text-danger">{error}</p>}</div>;
}
export const SelectField = ({ id, label, value, onChange, options }: { id: string; label: string; value: string; onChange: (v: string) => void; options: string[] }) => (
  <FormField id={id} label={label}><select id={id} className="input" value={value} onChange={(e) => onChange(e.target.value)}>{options.map((o) => <option key={o}>{o}</option>)}</select></FormField>
);
export const CheckboxField = ({ label, checked, onChange }: { label: string; checked: boolean; onChange: (v: boolean) => void }) => (
  <label className="flex cursor-pointer items-center gap-2 text-[13px]"><input type="checkbox" className="h-4 w-4 accent-[rgb(var(--brand))]" checked={checked} onChange={(e) => onChange(e.target.checked)} />{label}</label>
);
export const RadioCard = ({ title, hint, selected, onSelect, disabled }: { title: string; hint?: string; selected: boolean; onSelect: () => void; disabled?: boolean }) => (
  <button type="button" role="radio" aria-checked={selected} aria-disabled={disabled || undefined} disabled={disabled} onClick={onSelect} className={cx("card p-3 text-left", selected && "border-brand ring-1 ring-brand", disabled && "cursor-not-allowed opacity-60")}><div className="font-medium">{title}</div>{hint && <div className="text-[12px] text-muted">{hint}</div>}</button>
);
export const SearchInput = ({ value, onChange, label = "Search" }: { value: string; onChange: (v: string) => void; label?: string }) => (
  <input aria-label={label} className="input max-w-xs" placeholder={`${label}…`} value={value} onChange={(e) => onChange(e.target.value)} />
);
export const Spinner = () => <Loader2 className="animate-spin" size={16} aria-hidden />;

