import type { DeployShieldApi } from "@/services/adapters/api";
import type * as T from "@/types";
import * as d from "./data";
import { DEMO_SCAN_STAGES } from "@/features/scans/scanStages";

const delay = <R,>(v: R, ms = 250): Promise<R> => new Promise((r) => setTimeout(() => r(structuredClone(v)), ms));
const state = {
  projects: [...d.projects], findings: [...d.findings], policies: [...d.policies], notifications: [...d.notifications],
  reports: [{ id: "REP-1", name: "Weekly summary (mock)", format: "PDF", createdAt: "2026-11-27", projectId: "p1" }] as T.ReportItem[],
  scans: [...d.scans], user: null as T.AuthUser | null,
  sources: [] as T.ProjectSource[],
  users: [...d.users],
};
// Demo session survives a page refresh. Stores ONLY the fictional demo user (no token/secret), in sessionStorage, mock adapter only.
const KEY = "ds-demo-user";
const loadUser = (): T.AuthUser | null => { try { const v = sessionStorage.getItem(KEY); return v ? (JSON.parse(v) as T.AuthUser) : null; } catch { return null; } };
const saveUser = (u: T.AuthUser | null) => { try { if (u) sessionStorage.setItem(KEY, JSON.stringify(u)); else sessionStorage.removeItem(KEY); } catch { /* storage unavailable */ } };
state.user = loadUser();
const live = new Map<string, { cancelled: boolean }>();
let seq = 100;

export const MockDeployShieldApi: DeployShieldApi = {
  mode: "demo",
  health: { check: async () => ({ status: "UP" as const }) },
  auth: {
    login: async (email) => { if (!email.includes("@")) throw new Error("Invalid credentials (mock)"); state.user = { id: "u1", name: "Demo User", email, role: "Developer", demo: true }; saveUser(state.user); return delay(state.user); },
    register: async (name, email) => { state.user = { id: "u9", name, email, role: "Developer", demo: true }; saveUser(state.user); return delay(state.user); },
    me: () => delay(state.user),
    demoLogin: async (role) => { state.user = { id: "demo", name: `Demo ${role}`, email: "demo@example.test", role, demo: true }; saveUser(state.user); return delay(state.user, 150); },
    logout: async () => { state.user = null; saveUser(null); },
  },
  projects: {
    list: () => delay(state.projects), get: (id) => delay(state.projects.find((p) => p.id === id)),
    create: async (p) => {
      const np: T.Project = { id: `p${++seq}`, ...p, riskScore: 0, critical: 0, high: 0, medium: 0, low: 0, gate: "PASS", updatedAt: new Date().toISOString().slice(0, 10), status: "Active", sourceCount: 0 };
      state.projects.unshift(np); return delay(np);
    },
    update: async (id, patch) => {
      const p = state.projects.find((x) => x.id === id);
      if (!p) throw new Error("Project not found (mock)");
      Object.assign(p, patch, { updatedAt: new Date().toISOString().slice(0, 10) });
      return delay(p, 150);
    },
    remove: async (id) => {
      state.projects = state.projects.filter((x) => x.id !== id);
      state.sources = state.sources.filter((s) => s.projectId !== id);
      return delay(undefined, 150);
    },
    sources: (projectId) => delay(state.sources.filter((s) => s.projectId === projectId), 150),
    source: async (projectId, sourceId) => {
      const s = state.sources.find((x) => x.projectId === projectId && x.id === sourceId);
      if (!s) throw new Error("Source not found (mock)");
      return delay(s, 100);
    },
    sourceFiles: async () => delay([], 100),
    deleteSource: async (projectId, sourceId) => {
      state.sources = state.sources.filter((s) => !(s.projectId === projectId && s.id === sourceId));
      return delay(undefined, 100);
    },
    // Mock sources: nothing is uploaded or read. Metadata only, clearly flagged `mock: true`.
    uploadZip: async (projectId, file) => {
      const src: T.ProjectSource = { id: `src-${++seq}`, projectId, type: "ZIP", label: file.name, sizeBytes: file.size, status: "READY", createdAt: new Date().toISOString(), mock: true };
      state.sources.unshift(src);
      return delay({ source: src, message: "Mock source: file contents were not read or uploaded." }, 200);
    },
    connectRepository: async (projectId, repositoryUrl) => {
      const src: T.ProjectSource = { id: `src-${++seq}`, projectId, type: "GIT", label: repositoryUrl, status: "READY", createdAt: new Date().toISOString(), mock: true };
      state.sources.unshift(src);
      return delay({ source: src, message: "Mock source: repository was not contacted." }, 200);
    },
  },
  scans: {
    list: () => delay(state.scans), get: (id) => delay(state.scans.find((s) => s.id === id)),
    start: async (req) => {
      const id = `s${++seq}`; live.set(id, { cancelled: false });
      const pr = state.projects.find((p) => p.id === req.projectId);
      state.scans.unshift({ id, projectId: req.projectId, projectName: pr?.name ?? "unknown", status: "RUNNING", startedAt: new Date().toISOString().slice(0, 16).replace("T", " "), findings: 0, scanners: req.scanners, environment: req.environment });
      return delay({ scanId: id }, 200);
    },
    cancel: async (id) => { const l = live.get(id); if (l) l.cancelled = true; },
    events: (id, onEvent) => {
      // Simulated SSE stream — always labelled "Mock stream".
      const ctl = live.get(id) ?? { cancelled: false }; let i = 0; let p = 0; let closed = false; let started = false;
      const emit = (e: Omit<T.ScanEvent, "scanId" | "timestamp">) => onEvent({ scanId: id, timestamp: new Date().toISOString(), ...e });
      const timer = setInterval(() => {
        if (closed) return;
        if (ctl.cancelled) { emit({ type: "SCAN_CANCELLED", message: "Mock scan cancelled" }); clearInterval(timer); return; }
        if (!started) { started = true; emit({ type: "SCAN_STARTED", message: "Mock scan output: started" }); }
        const stage = DEMO_SCAN_STAGES[i];
        if (p === 0) emit({ type: "STAGE_STARTED", stage, message: `Mock scan output: ${stage} started` });
        p += 50; emit({ type: "STAGE_PROGRESS", stage, progress: p, message: `Mock scan output: ${stage} ${p}%` });
        if (stage === "Vulnerability scan" && p === 50) emit({ type: "FINDING_DISCOVERED", findingId: "F-1001", message: "Mock finding: F-1001 (example)" });
        if (stage === "Secret scan" && p === 50) emit({ type: "FINDING_DISCOVERED", findingId: "F-1003", message: "Mock finding: F-1003 (example)" });
        if (p >= 100) {
          emit({ type: "STAGE_COMPLETED", stage, message: `Mock scan output: ${stage} completed` }); i++; p = 0;
          if (i >= DEMO_SCAN_STAGES.length) {
            emit({ type: "SCAN_COMPLETED", message: "Demo scan result ready (mock data)" }); clearInterval(timer);
            const s = state.scans.find((x) => x.id === id); if (s) { s.status = "COMPLETED"; s.findings = 12; }
          }
        }
      }, 350);
      return { close: () => { closed = true; clearInterval(timer); }, label: "Mock stream" };
    },
    health: () => delay(["Vulnerability worker", "Misconfiguration worker", "Secret worker", "SBOM generator"].map((name) => ({ name, status: "Not connected" as const }))),
  },
  findings: {
    list: () => delay(state.findings), get: (id) => delay(state.findings.find((f) => f.id === id)),
    update: async (id, patch) => { const f = state.findings.find((x) => x.id === id)!; Object.assign(f, patch); return delay(f, 100); },
  },
  sbom: { get: () => delay(d.sbom) },
  risk: { get: () => delay(d.risk), graph: () => delay(d.graph), dashboard: () => delay(d.dashboard), history: () => delay(d.history) },
  remediation: { list: () => delay(d.remediation) },
  policies: {
    list: () => delay(state.policies),
    save: async (p) => { const i = state.policies.findIndex((x) => x.id === p.id); if (i >= 0) state.policies[i] = p; else state.policies.push(p); return delay(p, 100); },
    evaluate: async (projectId, environment) => {
      const open = state.findings.filter((f) => f.projectId === projectId && f.status === "OPEN");
      const rules: T.GateRuleResult[] = state.policies.filter((p) => p.enabled && (p.environment === "All" || p.environment === environment)).map((p) => {
        const hits = open.filter((f) => (p.id === "POL-CRIT" ? f.type === "VULNERABILITY" && f.severity === "CRITICAL" : f.policyId === p.id));
        return { policyId: p.id, name: p.name, blocking: p.blocking, passed: hits.length <= p.threshold, evidence: hits.length ? `Mock evidence: ${hits.map((h) => h.id).join(", ")}` : "No matching mock findings" };
      });
      const blocked = rules.some((r) => !r.passed && r.blocking); const warn = rules.some((r) => !r.passed);
      const result: T.GateResult = blocked ? "FAIL" : warn ? "WARN" : "PASS";
      const why = rules.filter((r) => !r.passed && r.blocking).map((r) => r.name);
      return delay({ result, environment, projectId, latestScan: "Demo scan " + (state.projects.find((p) => p.id === projectId)?.latestScan ?? "n/a"), rules,
        explanation: blocked ? `Deployment would be blocked in ${environment} by: ${why.join("; ")}. (Demo evaluation of mock data.)` : warn ? "Non-blocking rules failed; deployment would proceed with warnings. (Demo evaluation.)" : "All evaluated mock rules passed. (Demo evaluation.)" });
    },
  },
  reports: {
    list: () => delay(state.reports),
    create: async (r) => { const n: T.ReportItem = { ...r, id: `REP-${++seq}`, createdAt: new Date().toISOString().slice(0, 10) }; state.reports.unshift(n); return delay(n); },
  },
  notifications: { list: () => delay(state.notifications), markRead: async (id) => { const n = state.notifications.find((x) => x.id === id); if (n) n.read = true; } },
  admin: {
    users: () => delay(state.users),
    updateUserRole: async (userId, role) => {
      const u = state.users.find((x) => x.id === userId);
      if (!u) throw new Error("User not found (mock)");
      u.role = role;
      return delay(u, 100);
    },
    updateUserStatus: async (userId, active) => {
      const u = state.users.find((x) => x.id === userId);
      if (!u) throw new Error("User not found (mock)");
      u.active = active;
      return delay(u, 100);
    },
    audit: (filters) => {
      const rows = d.audit.filter((a) =>
        (!filters?.action || a.action.toLowerCase().includes(filters.action.toLowerCase())) &&
        (!filters?.actor || a.actor.toLowerCase().includes(filters.actor.toLowerCase())) &&
        (!filters?.result || a.result.toLowerCase() === filters.result.toLowerCase())
      );
      return delay(rows);
    },
    scannerHealth: () => delay(["Vulnerability worker", "Misconfiguration worker", "Secret worker", "SBOM generator"].map((name) => ({ name, status: "Not connected" as const }))),
  },
};
