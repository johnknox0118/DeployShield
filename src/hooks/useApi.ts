import { useQuery } from "@tanstack/react-query";
import { api } from "@/services/adapters";
import { useProject } from "@/app/providers";

export const useProjects = () => useQuery({ queryKey: ["projects"], queryFn: () => api.projects.list() });
export const useFindings = () => useQuery({ queryKey: ["findings"], queryFn: () => api.findings.list() });
export const useDashboard = () => useQuery({ queryKey: ["dashboard"], queryFn: () => api.risk.dashboard() });
export const useScans = () => useQuery({ queryKey: ["scans"], queryFn: () => api.scans.list() });
export function useProjectQuery<K extends "sbom" | "risk" | "graph" | "history" | "remediation">(kind: K) {
  const { projectId } = useProject();
  const fns = { sbom: () => api.sbom.get(projectId), risk: () => api.risk.get(projectId), graph: () => api.risk.graph(projectId), history: () => api.risk.history(projectId), remediation: () => api.remediation.list(projectId) };
  return useQuery({ queryKey: [kind, projectId], queryFn: fns[kind] as () => Promise<unknown> }) as unknown as ReturnType<typeof useQuery<Awaited<ReturnType<(typeof fns)[K]>>>>;
}
