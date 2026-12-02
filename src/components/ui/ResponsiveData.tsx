import type { ReactNode } from "react";
import { DataTable, type Column } from "./DataTable";
/** Desktop (md+) = sortable table; mobile = card list. Same rows, same click handler. */
export function ResponsiveData<R>({ rows, columns, rowKey, onRowClick, caption, pageSize, cardTitle, cardMeta }: { rows: R[]; columns: Column<R>[]; rowKey: (r: R) => string; onRowClick?: (r: R) => void; caption: string; pageSize?: number; cardTitle: (r: R) => ReactNode; cardMeta?: (keyof R | string)[] }) {
  const meta = columns.filter((c) => !cardMeta || cardMeta.includes(c.key));
  return (
    <>
      <div className="hidden md:block"><DataTable rows={rows} columns={columns} rowKey={rowKey} onRowClick={onRowClick} caption={caption} pageSize={pageSize} /></div>
      <ul className="space-y-2 md:hidden" aria-label={caption}>
        {rows.slice(0, 50).map((r) => (
          <li key={rowKey(r)}>
            <div className="card p-3" role={onRowClick ? "button" : undefined} tabIndex={onRowClick ? 0 : undefined} onClick={() => onRowClick?.(r)} onKeyDown={(e) => { if (onRowClick && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); onRowClick(r); } }}>
              <div className="font-medium">{cardTitle(r)}</div>
              <dl className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1 text-[12px]">{meta.map((c) => <div key={c.key}><dt className="text-muted">{c.header}</dt><dd>{c.render(r)}</dd></div>)}</dl>
            </div>
          </li>
        ))}
      </ul>
    </>
  );
}
