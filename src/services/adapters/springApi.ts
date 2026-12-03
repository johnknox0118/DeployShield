import type { DeployShieldApi } from "./api";
import { http, ApiError } from "../http/client";
import { openScanEvents } from "../sse/sseClient";

/** Backend-ready implementation. Endpoints follow the Spring Boot contract in the spec. */
export const SpringDeployShieldApi: DeployShieldApi = {
  mode: "backend",
  health: { check: () => http("/health") },
  auth: {
    login: (email, password) => http("/auth/login", { method: "POST", body: JSON.stringify({ email, password }) }),
    register: (name, email, password) => http("/auth/register", { method: "POST", body: JSON.stringify({ name, email, password }) }),
    // 401 from /auth/me simply means "not signed in" — not an application error.
    me: async () => { try { return await http("/auth/me"); } catch (e) { if (e instanceof ApiError && e.status === 401) return null; throw e; } },
    demoLogin: () => Promise.reject(new Error("Demo login is not available with a backend")),
    logout: () => http("/auth/logout", { method: "POST" }),
  },
  projects: {
    list: () => http("/projects"), get: (id) => http(`/projects/${encodeURIComponent(id)}`),
    create: (p) => http("/projects", { method: "POST", body: JSON.stringify(p) }),
    update: (id, patch) => http(`/projects/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(patch) }),
    remove: (id) => http(`/projects/${encodeURIComponent(id)}`, { method: "DELETE" }),
    sources: (projectId) => http(`/projects/${encodeURIComponent(projectId)}/sources`),
    source: (projectId, sourceId) => http(`/projects/${encodeURIComponent(projectId)}/sources/${encodeURIComponent(sourceId)}`),
    sourceFiles: (projectId, sourceId, category) => {
      const q = category ? `?category=${encodeURIComponent(category)}` : "";
      return http(`/projects/${encodeURIComponent(projectId)}/sources/${encodeURIComponent(sourceId)}/files${q}`);
    },
    deleteSource: (projectId, sourceId) => http(`/projects/${encodeURIComponent(projectId)}/sources/${encodeURIComponent(sourceId)}`, { method: "DELETE" }),
    uploadZip: (projectId, file) => { const fd = new FormData(); fd.append("file", file, file.name); return http(`/projects/${encodeURIComponent(projectId)}/uploads`, { method: "POST", body: fd }); },
    connectRepository: (projectId, repositoryUrl) => http(`/projects/${encodeURIComponent(projectId)}/repository`, { method: "POST", body: JSON.stringify({ repositoryUrl }) }),
  },
  scans: {
    list: () => http("/scans"), get: (id) => http(`/scans/${encodeURIComponent(id)}`),
    start: (req) => http("/scans", { method: "POST", body: JSON.stringify(req) }),
    cancel: (id) => http(`/scans/${encodeURIComponent(id)}/cancel`, { method: "POST" }),
    events: (id, cb) => openScanEvents(id, cb),
    health: () => http("/scans/health"),
  },
  findings: {
    list: () => http("/findings"), get: (id) => http(`/findings/${id}`),
    update: (id, patch) => http(`/findings/${id}`, { method: "PATCH", body: JSON.stringify(patch) }),
  },
  sbom: { get: (pid) => http(`/projects/${pid}/sbom`) },
  risk: {
    get: (pid) => http(`/projects/${pid}/risk`), graph: (pid) => http(`/projects/${pid}/graph`),
    dashboard: () => http("/dashboard"), history: (pid) => http(`/projects/${pid}/history`),
  },
  remediation: { list: (pid) => http(`/projects/${pid}/remediations`) },
  policies: {
    list: () => http("/policies"), save: (p) => http(`/policies/${p.id}`, { method: "PATCH", body: JSON.stringify(p) }),
    evaluate: (projectId, environment) => http("/policy-gates/evaluate", { method: "POST", body: JSON.stringify({ projectId, environment }) }),
  },
  reports: { list: () => http("/reports"), create: (r) => http("/reports", { method: "POST", body: JSON.stringify(r) }) },
  notifications: { list: () => http("/notifications"), markRead: (id) => http(`/notifications/${id}/read`, { method: "PATCH" }) },
  admin: {
    users: () => http("/admin/users"),
    updateUserRole: (userId, role) => http(`/admin/users/${encodeURIComponent(userId)}/role`, { method: "PATCH", body: JSON.stringify({ role }) }),
    updateUserStatus: (userId, active) => http(`/admin/users/${encodeURIComponent(userId)}/status`, { method: "PATCH", body: JSON.stringify({ active }) }),
    audit: (filters) => {
      const p = new URLSearchParams();
      if (filters?.action) p.set("action", filters.action);
      if (filters?.result) p.set("result", filters.result);
      if (filters?.actor) p.set("actor", filters.actor);
      const q = p.toString();
      return http(`/admin/audit${q ? `?${q}` : ""}`);
    },
    scannerHealth: () => http("/admin/scanner-health"),
    updateScannerDb: () => http("/admin/scanner-health/update-db", { method: "POST" }),
  },
};
