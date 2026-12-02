import { type ReactNode } from "react";
import { Inbox, ShieldAlert } from "lucide-react";
import type { UseQueryResult } from "@tanstack/react-query";

/* States */
export const LoadingSkeleton = ({ rows = 4 }: { rows?: number }) => (
  <div role="status" aria-live="polite" className="space-y-2"><span className="sr-only">Loading…</span>
    {Array.from({ length: rows }).map((_, i) => <div key={i} className="h-9 animate-pulse rounded-lg bg-elevated" />)}</div>
);
export const EmptyState = ({ title, hint, action }: { title: string; hint?: string; action?: ReactNode }) => (
  <div className="flex flex-col items-center gap-2 py-10 text-center"><Inbox className="text-muted" aria-hidden /><div className="font-medium">{title}</div>{hint && <div className="max-w-sm text-muted">{hint}</div>}{action}</div>
);
export const ErrorState = ({ error, onRetry }: { error: unknown; onRetry?: () => void }) => (
  <div role="alert" className="flex flex-col items-center gap-2 py-10 text-center"><ShieldAlert className="text-danger" aria-hidden /><div className="font-medium">Something went wrong</div><div className="text-muted">{(error as Error)?.message ?? "Unknown error"}</div>{onRetry && <button className="btn" onClick={onRetry}>Retry</button>}</div>
);
/** Handles Loading / Error / Empty / Loaded for any query. */
export function QueryState<T>({ q, children, isEmpty, empty }: { q: UseQueryResult<T | undefined | null>; children: (d: T) => ReactNode; isEmpty?: (d: T) => boolean; empty?: ReactNode }) {
  if (q.isLoading) return <LoadingSkeleton />;
  if (q.isError) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  if (q.data === undefined || q.data === null) return <>{empty ?? <EmptyState title="Nothing here yet" />}</>;
  if (isEmpty?.(q.data as T)) return <>{empty ?? <EmptyState title="Nothing here yet" />}</>;
  return <>{children(q.data as T)}</>;
}

