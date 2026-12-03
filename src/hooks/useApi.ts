import { useQuery } from "@tanstack/react-query";
import { api } from "@/services/adapters";
import { useAuth, useProject } from "@/app/providers";

export const useProjects = () => {
  const { user, mode } = useAuth();
  return useQuery({ queryKey: ["projects", user?.id ?? "anon"], queryFn: () => api.projects.list(), enabled: mode === "demo" || !!user });
};
export const useFindings = () => useQuery({ queryKey: ["findings"], queryFn: () => api.findings.list() });
export const useDashboard = (enabled = true) => useQuery({ queryKey: ["dashboard"], queryFn: () => api.risk.dashboard(), enabled });
export const useScans = () => useQuery({ queryKey: ["scans"], queryFn: () => api.scans.list() });
export function useProjectQuery<K extends "sbom" | "risk" | "graph" | "history" | "remediation">(kind: K, enabled = true) {
  const { mode } = useAuth();
  const { projectId } = useProject();
  const fns = { sbom: () => api.sbom.get(projectId), risk: () => api.risk.get(projectId), graph: () => api.risk.graph(projectId), history: () => api.risk.history(projectId), remediation: () => api.remediation.list(projectId) };
  return useQuery({ queryKey: [kind, projectId], queryFn: fns[kind] as () => Promise<unknown>, enabled: enabled && (mode === "demo" || !!projectId) }) as unknown as ReturnType<typeof useQuery<Awaited<ReturnType<(typeof fns)[K]>>>>;
}
