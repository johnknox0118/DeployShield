import { useQuery } from "@tanstack/react-query";
import { api } from "@/services/adapters";
import type { BackendStatus } from "@/types";
/** Demo mode / Backend checking / Backend connected / Backend unavailable. "connected" only after a successful GET /health. */
export function useBackendStatus(): BackendStatus {
  const q = useQuery({ queryKey: ["health"], queryFn: () => api.health.check(), enabled: api.mode === "backend", retry: 0, refetchInterval: 30_000 });
  if (api.mode === "demo") return "demo";
  if (q.isLoading) return "checking";
  return q.isSuccess && q.data.status === "UP" ? "connected" : "unavailable";
}
export const STATUS_LABEL: Record<BackendStatus, string> = { demo: "Demo mode — no backend", checking: "Backend checking…", connected: "Backend connected", unavailable: "Backend unavailable" };
