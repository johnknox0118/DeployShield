import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { QueryClient, QueryClientProvider, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/services/adapters";
import type { AuthUser, Project } from "@/types";
import { can, type Permission } from "./permissions";
import { MotionProvider } from "@/components/motion/MotionProvider";

type Theme = "system" | "dark" | "light";
const ThemeCtx = createContext<{ theme: Theme; setTheme: (t: Theme) => void }>({ theme: "system", setTheme: () => {} });
export const useTheme = () => useContext(ThemeCtx);

function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setTheme] = useState<Theme>(() => (localStorage.getItem("ds-theme") as Theme) || "dark");
  useEffect(() => {
    localStorage.setItem("ds-theme", theme);
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const apply = () => document.documentElement.setAttribute("data-theme", theme === "system" ? (mq.matches ? "dark" : "light") : theme);
    apply(); mq.addEventListener("change", apply); return () => mq.removeEventListener("change", apply);
  }, [theme]);
  return <ThemeCtx.Provider value={{ theme, setTheme }}>{children}</ThemeCtx.Provider>;
}

interface AuthState { user: AuthUser | null; loading: boolean; setUser: (u: AuthUser | null) => void; logout: () => Promise<void>; can: (p: Permission) => boolean; mode: "demo" | "backend" }
const AuthCtx = createContext<AuthState>(null as unknown as AuthState);
export const useAuth = () => useContext(AuthCtx);

function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const [user, setUser] = useState<AuthUser | null>(null);
  const me = useQuery({ queryKey: ["me"], queryFn: () => api.auth.me() });
  useEffect(() => { if (me.data) setUser(me.data); }, [me.data]);
  const value = useMemo<AuthState>(() => ({
    user, loading: me.isLoading || (!!me.data && !user), setUser, mode: api.mode,
    logout: async () => { try { await api.auth.logout(); } finally { setUser(null); qc.clear(); } },
    can: (p) => can(user?.role, p),
  }), [user, me.isLoading, qc]);
  return <AuthCtx.Provider value={value}>{children}</AuthCtx.Provider>;
}

const ProjectCtx = createContext<{ projectId: string; setProjectId: (id: string) => void; projects: Project[] }>({ projectId: "p1", setProjectId: () => {}, projects: [] });
export const useProject = () => useContext(ProjectCtx);
function ProjectProvider({ children }: { children: ReactNode }) {
  const { user, mode } = useAuth();
  const [projectId, setProjectId] = useState(() => (mode === "demo" ? "p1" : ""));
  const { data } = useQuery({ queryKey: ["projects"], queryFn: () => api.projects.list(), enabled: mode === "demo" || !!user });
  useEffect(() => {
    if (!data?.length) return;
    if (!data.some((p) => p.id === projectId)) setProjectId(data[0].id);
  }, [data, projectId]);
  return <ProjectCtx.Provider value={{ projectId, setProjectId, projects: data ?? [] }}>{children}</ProjectCtx.Provider>;
}

export const queryClient = new QueryClient({ defaultOptions: { queries: { retry: 0, refetchOnWindowFocus: false } } });
export function Providers({ children }: { children: ReactNode }) {
  return (
    <QueryClientProvider client={queryClient}>
      <MotionProvider><ThemeProvider><AuthProvider><ProjectProvider>{children}</ProjectProvider></AuthProvider></ThemeProvider></MotionProvider>
    </QueryClientProvider>
  );
}
