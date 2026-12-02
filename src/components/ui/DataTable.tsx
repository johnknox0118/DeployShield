import { useEffect, useState, type ReactNode } from "react";
import { ChevronDown, ChevronUp } from "lucide-react";
import { cx } from "./cx";

/* DataTable: sorting + pagination + horizontal scroll */
export interface Column<R> { key: string; header: string; render: (r: R) => ReactNode; sort?: (r: R) => string | number; className?: string }
export function DataTable<R>({ rows, columns, rowKey, onRowClick, pageSize = 8, caption }: { rows: R[]; columns: Column<R>[]; rowKey: (r: R) => string; onRowClick?: (r: R) => void; pageSize?: number; caption: string }) {
  const [sortKey, setSortKey] = useState<string>(); const [dir, setDir] = useState<1 | -1>(1); const [page, setPage] = useState(0);
  useEffect(() => setPage(0), [rows.length]);
  const col = columns.find((c) => c.key === sortKey);
  const sorted = col?.sort ? [...rows].sort((a, b) => { const x = col.sort!(a), y = col.sort!(b); return (x > y ? 1 : x < y ? -1 : 0) * dir; }) : rows;
  const pages = Math.max(1, Math.ceil(sorted.length / pageSize)); const slice = sorted.slice(page * pageSize, page * pageSize + pageSize);
  return (
    <div>
      <div className="overflow-x-auto rounded-lg border border-line">
        <table className="w-full min-w-[640px] border-collapse"><caption className="sr-only">{caption}</caption>
          <thead className="bg-elevated"><tr>{columns.map((c) => (
            <th key={c.key} scope="col" className="th" aria-sort={sortKey === c.key ? (dir === 1 ? "ascending" : "descending") : undefined}>
              {c.sort ? <button className="inline-flex items-center gap-1" onClick={() => { if (sortKey === c.key) setDir((d) => (d === 1 ? -1 : 1)); else { setSortKey(c.key); setDir(1); } }}>{c.header}{sortKey === c.key && (dir === 1 ? <ChevronUp size={12} /> : <ChevronDown size={12} />)}</button> : c.header}
            </th>))}</tr></thead>
          <tbody>{slice.map((r) => (
            <tr key={rowKey(r)} className={cx("hover:bg-elevated", onRowClick && "cursor-pointer")} onClick={() => onRowClick?.(r)} tabIndex={onRowClick ? 0 : undefined} onKeyDown={(e) => { if (onRowClick && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); onRowClick(r); } }}>
              {columns.map((c) => <td key={c.key} className={cx("td", c.className)}>{c.render(r)}</td>)}
            </tr>))}</tbody>
        </table>
      </div>
      <div className="mt-2 flex items-center justify-between text-[12px] text-muted">
        <span>{sorted.length} result{sorted.length === 1 ? "" : "s"}</span>
        <div className="flex items-center gap-2"><button className="btn h-7" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button><span>Page {page + 1} / {pages}</span><button className="btn h-7" disabled={page >= pages - 1} onClick={() => setPage(page + 1)}>Next</button></div>
      </div>
    </div>
  );
}

