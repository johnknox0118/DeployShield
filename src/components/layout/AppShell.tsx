import { useRef, useState } from "react";
import { Link, NavLink, Navigate, Outlet, useLocation, useNavigate } from "react-router-dom";
import { Activity, Bell, Boxes, ChevronsLeft, ChevronsRight, FileText, FolderKanban, Gauge, GitBranch, HelpCircle, History, LayoutDashboard, Menu, Moon, Network, PlayCircle, Search, Settings, Shield, ShieldCheck, SlidersHorizontal, Sun, Users, Wrench, Monitor, Package } from "lucide-react";
import { useAuth, useProject, useTheme } from "@/app/providers";
import { LoadingSkeleton, cx } from "@/components/ui";
import { AmbientBackground, PageTransition } from "@/components/effects";
import { useFocusTrap } from "@/hooks/useFocusTrap";
import { STATUS_LABEL, useBackendStatus } from "@/hooks/useBackendStatus";

const NAV = [
  { to: "/app/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { to: "/app/projects", label: "Projects", icon: FolderKanban },
  { to: "/app/scans/new", label: "Scan & Analyze", icon: PlayCircle },
  { to: "/app/findings", label: "Findings", icon: Search },
  { to: "/app/risk", label: "Contextual Risk", icon: Gauge },
  { to: "/app/graph", label: "Security Graph", icon: Network },
  { to: "/app/sbom", label: "SBOM & Dependencies", icon: Package },
  { to: "/app/artifacts", label: "Container Artifacts", icon: Boxes },
  { to: "/app/registries", label: "Registries & Trust", icon: Shield },
  { to: "/app/clusters", label: "Kubernetes Clusters", icon: Monitor },
  { to: "/app/admissions", label: "Admission Audit", icon: Activity },
  { to: "/app/remediation", label: "Remediation", icon: Wrench },
  { to: "/app/policies", label: "Policies & Gates", icon: ShieldCheck },
  { to: "/app/cicd", label: "CI/CD", icon: GitBranch },
  { to: "/app/reports", label: "Reports", icon: FileText },
  { to: "/app/history", label: "Audit History", icon: History },
  { to: "/app/notifications", label: "Notifications", icon: Bell },
  { to: "/app/settings", label: "Settings", icon: Settings },
];
const ADMIN = [
  { to: "/admin/users", label: "Users", icon: Users }, { to: "/admin/roles", label: "Roles", icon: Shield },
  { to: "/admin/scanner-health", label: "Scanner Health", icon: Activity }, { to: "/admin/risk-profiles", label: "Risk Profiles", icon: SlidersHorizontal }, { to: "/admin/system", label: "System", icon: Boxes }, { to: "/admin/audit", label: "Audit", icon: History },
];

function SidebarNav({ collapsed, onNavigate }: { collapsed: boolean; onNavigate?: () => void }) {
  const { can } = useAuth();
  const item = (n: (typeof NAV)[number]) => (
    <NavLink key={n.to} to={n.to} onClick={onNavigate} title={collapsed ? n.label : undefined}
      className={({ isActive }) => cx("flex items-center gap-3 rounded-lg px-3 py-2 text-[13px]", isActive ? "bg-brand/15 text-brand nav-glow" : "text-muted hover:bg-elevated hover:text-fg", collapsed && "justify-center px-0")}>
      <n.icon size={17} aria-hidden /><span className={collapsed ? "sr-only" : ""}>{n.label}</span>
    </NavLink>
  );
  return (
    <nav aria-label="Primary" className="flex-1 space-y-1 overflow-y-auto p-3">
      {NAV.map(item)}
      {can("admin:view") && <><div className={cx("px-3 pb-1 pt-4 text-[12px] text-muted", collapsed && "sr-only")}>Admin</div>{ADMIN.map(item)}</>}
    </nav>
  );
}

function Brand({ collapsed }: { collapsed: boolean }) {
  return <Link to="/" className="flex h-14 items-center gap-2 border-b border-line px-4 font-semibold"><Shield className="text-brand" aria-hidden /><span className={collapsed ? "sr-only" : ""}>DeployShield</span></Link>;
}

export function MobileNav({ onClose }: { onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useFocusTrap(ref, true, onClose); // focus in, Tab trap, Escape, inert background, focus returns to the menu button
  return (
    <div className="fixed inset-0 z-50 flex md:hidden">
      <div className="absolute inset-0 bg-black/50" onClick={onClose} aria-hidden />
      <div ref={ref} role="dialog" aria-modal="true" aria-label="Navigation menu" tabIndex={-1} className="glass-strong relative flex w-64 flex-col">
        <div className="flex items-center justify-between border-b border-line pr-2"><Brand collapsed={false} /><button className="btn h-8 px-2" aria-label="Close navigation" onClick={onClose}>✕</button></div>
        <SidebarNav collapsed={false} onNavigate={onClose} />
      </div>
    </div>
  );
}

export function AppShell() {
  const { user, loading, logout } = useAuth(); const status = useBackendStatus();
  const { theme, setTheme } = useTheme();
  const { projectId, setProjectId, projects } = useProject();
  const [collapsed, setCollapsed] = useState(false); const [mobile, setMobile] = useState(false);
  const loc = useLocation(); const nav = useNavigate();
  if (loading) return <div className="p-8"><LoadingSkeleton /></div>;
  if (!user) return <Navigate to="/login" replace state={{ from: loc.pathname }} />;
  const crumbs = loc.pathname.split("/").filter(Boolean);
  const themeIcon = theme === "dark" ? Moon : theme === "light" ? Sun : Monitor; const ThemeIcon = themeIcon;
  const nextTheme = theme === "dark" ? "light" : theme === "light" ? "system" : "dark";
  return (
    <div className="relative flex h-full"><AmbientBackground />
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-[60] focus:bg-surface focus:p-2">Skip to content</a>
      <aside className={cx("glass-strong relative z-10 hidden shrink-0 flex-col border-r border-line md:flex", collapsed ? "w-[72px]" : "w-64")}>
        <Brand collapsed={collapsed} /><SidebarNav collapsed={collapsed} />
        <button className="btn m-3" onClick={() => setCollapsed(!collapsed)} aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}>{collapsed ? <ChevronsRight size={16} /> : <><ChevronsLeft size={16} />Collapse</>}</button>
      </aside>
      {mobile && <MobileNav onClose={() => setMobile(false)} />}
      <div className="relative z-10 flex min-w-0 flex-1 flex-col">
        <header className="glass-strong flex h-14 min-w-0 items-center gap-1.5 border-b border-line px-2 sm:gap-2 sm:px-3 md:px-5">
          <button className="btn px-2 md:hidden" aria-label="Open navigation" onClick={() => setMobile(true)}><Menu size={16} /></button>
          <label className="sr-only" htmlFor="proj">Current project</label>
          <select id="proj" className="input w-24 min-w-0 sm:w-40 md:w-52" value={projectId} onChange={(e) => setProjectId(e.target.value)}>{projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
          <nav aria-label="Breadcrumb" className="mono ml-2 hidden items-center gap-1 truncate text-muted lg:flex">{crumbs.map((c, i) => <span key={i} className="flex items-center gap-1">{i > 0 && <span aria-hidden>/</span>}{i < crumbs.length - 1 ? <Link className="hover:text-fg" to={"/" + crumbs.slice(0, i + 1).join("/")}>{c}</Link> : <span aria-current="page" className="text-fg">{c}</span>}</span>)}</nav>
          <div className="ml-auto flex min-w-0 items-center gap-1.5 sm:gap-2">
            <span role="status" data-status={status} className={cx("hidden rounded-md border px-2 py-1 text-[12px] sm:inline", status === "demo" ? "border-info/40 bg-info/10 text-info" : status === "connected" ? "border-success/40 text-success" : status === "unavailable" ? "border-danger/40 text-danger" : "border-line text-muted")}>{STATUS_LABEL[status]}</span>
            <button className="btn px-2" aria-label={`Theme: ${theme}. Switch to ${nextTheme}`} onClick={() => setTheme(nextTheme)}><ThemeIcon size={16} /></button>
            <Link className="btn px-2" aria-label="Notifications" to="/app/notifications"><Bell size={16} /></Link>
            <Link className="btn hidden px-2 sm:inline-flex" aria-label="Help and documentation" to="/docs"><HelpCircle size={16} /></Link>
            <details className="relative"><summary className="btn max-w-[84px] list-none truncate px-2" aria-label="User menu">{user.name.split(" ")[0]}</summary>
              <div className="glass-strong absolute right-0 z-40 mt-1 w-56 rounded-xl p-2"><div className="px-2 py-1 text-[12px] text-muted">{user.email}<br />Role: {user.role}</div>
                <button className="btn mt-1 w-full" onClick={async () => { await logout(); nav("/"); }}>Sign out</button></div></details>
          </div>
        </header>
        <main id="main" className="flex-1 overflow-y-auto p-4 md:p-6"><PageTransition><Outlet /></PageTransition></main>
      </div>
    </div>
  );
}
