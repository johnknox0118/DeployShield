import type { DeployShieldApi } from "./api";
import type * as T from "@/types";
import { http, httpDownload, httpPaged, ApiError } from "../http/client";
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
    compare: (projectId, baselineScanId, targetScanId) => {
      const q = new URLSearchParams({ baselineScanId, targetScanId }).toString();
      return http(`/projects/${encodeURIComponent(projectId)}/scans/compare?${q}`);
    },
    health: () => http("/scans/health"),
  },
  findings: {
    list: () => http("/findings"), get: (id) => http(`/findings/${encodeURIComponent(id)}`),
    update: (id, patch) => http(`/findings/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(patch) }),
    intelligence: (id) => http(`/findings/${encodeURIComponent(id)}/intelligence`),
    risk: (id) => http(`/findings/${encodeURIComponent(id)}/risk`),
    history: (id) => http(`/findings/${encodeURIComponent(id)}/history`),
    review: (id, req) => http(`/findings/${encodeURIComponent(id)}/review`, { method: "POST", body: JSON.stringify(req) }),
  },
  sbom: {
    get: (pid) => http(`/projects/${encodeURIComponent(pid)}/sbom`),
    artifacts: (pid) => http(`/projects/${encodeURIComponent(pid)}/sbom/artifacts`),
    downloadArtifact: (pid, artifactId) =>
      httpDownload(`/projects/${encodeURIComponent(pid)}/sbom/artifacts/${encodeURIComponent(artifactId)}/download`, `sbom-${artifactId}.cdx.json`),
    components: (pid, params) => {
      const q = new URLSearchParams();
      if (params?.search) q.set("search", params.search);
      if (params?.ecosystem && params.ecosystem !== "All") q.set("ecosystem", params.ecosystem);
      if (params?.version) q.set("version", params.version);
      if (params?.vulnerableOnly) q.set("vulnerableOnly", "true");
      if (params?.license && params.license !== "All") q.set("license", params.license);
      if (params?.dependencyType && params.dependencyType !== "All") q.set("dependencyType", params.dependencyType);
      if (params?.page !== undefined) q.set("page", String(params.page));
      if (params?.size !== undefined) q.set("size", String(params.size));
      const qs = q.toString();
      return httpPaged<T.SbomComponent>(`/projects/${encodeURIComponent(pid)}/components${qs ? `?${qs}` : ""}`);
    },
    componentDetail: (pid, cid) => http(`/projects/${encodeURIComponent(pid)}/components/${encodeURIComponent(cid)}`),
    dependencyGraph: (pid, params) => {
      const q = new URLSearchParams();
      if (params?.onlyVulnerable) q.set("onlyVulnerable", "true");
      if (params?.search) q.set("search", params.search);
      if (params?.maxNodes !== undefined) q.set("maxNodes", String(params.maxNodes));
      const qs = q.toString();
      return http(`/projects/${encodeURIComponent(pid)}/dependency-graph${qs ? `?${qs}` : ""}`);
    },
    licenses: (pid, license) => {
      const q = license && license !== "All" ? `?license=${encodeURIComponent(license)}` : "";
      return http(`/projects/${encodeURIComponent(pid)}/licenses${q}`);
    },
  },
  risk: {
    get: (pid) => http(`/projects/${encodeURIComponent(pid)}/risk`),
    summary: (pid) => http(`/projects/${encodeURIComponent(pid)}/risk/summary`),
    prioritized: (pid, params) => {
      const q = new URLSearchParams();
      if (params?.classification && params.classification !== "ALL") q.set("classification", params.classification);
      if (params?.kevOnly) q.set("kevOnly", "true");
      if (params?.unknownContextOnly) q.set("unknownContextOnly", "true");
      if (params?.category && params.category !== "ALL") q.set("category", params.category);
      if (params?.minCoverage !== undefined) q.set("minCoverage", String(params.minCoverage));
      if (params?.sortBy) q.set("sortBy", params.sortBy);
      if (params?.page !== undefined) q.set("page", String(params.page));
      if (params?.size !== undefined) q.set("size", String(params.size));
      const qs = q.toString();
      return http(`/projects/${encodeURIComponent(pid)}/risk/prioritized${qs ? `?${qs}` : ""}`);
    },
    assessmentRuns: (pid) => http(`/projects/${encodeURIComponent(pid)}/risk/history`),
    reassess: (pid, profileVersionId) => {
      const qs = profileVersionId ? `?profileVersionId=${encodeURIComponent(profileVersionId)}` : "";
      return http(`/projects/${encodeURIComponent(pid)}/risk/reassess${qs}`, { method: "POST" });
    },
    assetContext: (pid) => http(`/projects/${encodeURIComponent(pid)}/asset-context`),
    updateAssetContext: (pid, req) => http(`/projects/${encodeURIComponent(pid)}/asset-context`, { method: "PUT", body: JSON.stringify(req) }),
    assetContextHistory: (pid) => http(`/projects/${encodeURIComponent(pid)}/asset-context/history`),
    profiles: () => http("/risk/profiles"),
    analytics: () => http("/risk/analytics"),
    graph: (pid) => http(`/projects/${encodeURIComponent(pid)}/graph`),
    dashboard: () => http("/dashboard"),
    history: (pid) => http(`/projects/${encodeURIComponent(pid)}/history`),
  },
  analytics: {
    get: (params) => {
      const q = new URLSearchParams();
      if (params?.projectId) q.set("projectId", params.projectId);
      if (params?.scanId) q.set("scanId", params.scanId);
      const qs = q.toString();
      return http(`/analytics${qs ? `?${qs}` : ""}`);
    },
  },
  intelligence: {
    providers: () => http("/intelligence/providers"),
  },
  securityGraph: {
    getLatest: (pid, maxNodes = 500) => http(`/projects/${encodeURIComponent(pid)}/security-graph?maxNodes=${maxNodes}`),
    getByScan: (sid, maxNodes = 500) => http(`/scans/${encodeURIComponent(sid)}/security-graph?maxNodes=${maxNodes}`),
    listSnapshots: (pid) => http(`/projects/${encodeURIComponent(pid)}/security-graphs`),
    getSnapshot: (gid, maxNodes = 500) => http(`/security-graphs/${encodeURIComponent(gid)}?maxNodes=${maxNodes}`),
    getNode: (gid, nid) => http(`/security-graphs/${encodeURIComponent(gid)}/nodes/${encodeURIComponent(nid)}`),
    getEdge: (gid, eid) => http(`/security-graphs/${encodeURIComponent(gid)}/edges/${encodeURIComponent(eid)}`),
    listPaths: (gid, params) => {
      const q = new URLSearchParams();
      if (params?.minTier) q.set("minTier", params.minTier);
      if (params?.page !== undefined) q.set("page", String(params.page));
      if (params?.size !== undefined) q.set("size", String(params.size));
      const qs = q.toString();
      return http(`/security-graphs/${encodeURIComponent(gid)}/paths${qs ? `?${qs}` : ""}`);
    },
    getPath: (gid, pathId) => http(`/security-graphs/${encodeURIComponent(gid)}/paths/${encodeURIComponent(pathId)}`),
    compare: (pid, baselineGraphId, targetGraphId) =>
      http(`/projects/${encodeURIComponent(pid)}/security-graphs/compare?baselineGraphId=${encodeURIComponent(baselineGraphId)}&targetGraphId=${encodeURIComponent(targetGraphId)}`),
    projectAnalytics: (pid) => http(`/projects/${encodeURIComponent(pid)}/security-graph/analytics`),
    orgAnalytics: () => http("/security-graph/analytics"),
    regenerate: (pid) => http(`/projects/${encodeURIComponent(pid)}/security-graph/regenerate`, { method: "POST" }),
  },
  remediation: {
    list: (pid) => http(`/projects/${encodeURIComponent(pid)}/remediations`),
    recommendations: (pid) => http(`/projects/${encodeURIComponent(pid)}/remediations/recommendations`),
    generate: (pid) => http(`/projects/${encodeURIComponent(pid)}/remediations/generate`, { method: "POST" }),
    forFinding: (fid) => http(`/findings/${encodeURIComponent(fid)}/remediations`),
    detail: (rid) => http(`/remediations/${encodeURIComponent(rid)}`),
    simulate: (pid, req) => http(`/projects/${encodeURIComponent(pid)}/remediation-simulations`, { method: "POST", body: JSON.stringify(req) }),
    simulations: (pid) => http(`/projects/${encodeURIComponent(pid)}/remediation-simulations`),
    simulation: (sid) => http(`/remediation-simulations/${encodeURIComponent(sid)}`),
    optimize: (pid, req) => http(`/projects/${encodeURIComponent(pid)}/remediation-optimization`, { method: "POST", body: JSON.stringify(req ?? {}) }),
    createPlan: (pid, req) => http(`/projects/${encodeURIComponent(pid)}/remediation-plans`, { method: "POST", body: JSON.stringify(req) }),
    plans: (pid) => http(`/projects/${encodeURIComponent(pid)}/remediation-plans`),
    plan: (planId) => http(`/remediation-plans/${encodeURIComponent(planId)}`),
    addPlanItem: (planId, req) => http(`/remediation-plans/${encodeURIComponent(planId)}/items`, { method: "POST", body: JSON.stringify(req) }),
    updatePlanItem: (planId, itemId, req) => http(`/remediation-plans/${encodeURIComponent(planId)}/items/${encodeURIComponent(itemId)}`, { method: "PATCH", body: JSON.stringify(req) }),
    archivePlan: (planId) => http(`/remediation-plans/${encodeURIComponent(planId)}/archive`, { method: "POST" }),
    verifyPlan: (planId, verificationScanId) => http(`/remediation-plans/${encodeURIComponent(planId)}/verify`, { method: "POST", body: JSON.stringify(verificationScanId ? { verificationScanId } : {}) }),
    history: (pid) => http(`/projects/${encodeURIComponent(pid)}/remediations/history`),
    analytics: (pid) => http(`/projects/${encodeURIComponent(pid)}/remediations/analytics`),
    orgAnalytics: () => http("/remediations/analytics"),
  },
  policies: {
    list: () => http("/policies"),
    save: (p) => http(`/policies/${p.id}`, { method: "PATCH", body: JSON.stringify(p) }),
    evaluate: (projectId, environment) => http("/policy-gates/evaluate", { method: "POST", body: JSON.stringify({ projectId, environment }) }),
    ruleRegistry: () => http("/policy-rule-registry"),
    templates: () => http("/policy-templates"),
    listSecurityPolicies: () => http("/policies"),
    getSecurityPolicy: (policyId) => http(`/policies/${policyId}`),
    createSecurityPolicy: (req) => http("/policies", { method: "POST", body: JSON.stringify(req) }),
    deactivateSecurityPolicy: (policyId) => http(`/policies/${policyId}/deactivate`, { method: "POST" }),
    archiveSecurityPolicy: (policyId) => http(`/policies/${policyId}/archive`, { method: "POST" }),
    createDraftVersion: (policyId, req) => http(`/policies/${policyId}/versions`, { method: "POST", body: JSON.stringify(req) }),
    updateDraftVersion: (policyId, versionId, req) => http(`/policies/${policyId}/versions/${versionId}`, { method: "PATCH", body: JSON.stringify(req) }),
    activatePolicy: (policyId, versionId) => http(versionId ? `/policies/${policyId}/activate?versionId=${encodeURIComponent(versionId)}` : `/policies/${policyId}/activate`, { method: "POST" }),
    restoreVersionAsDraft: (policyId, versionId) => http(`/policies/${policyId}/versions/${versionId}/restore`, { method: "POST" }),
    compareVersions: (policyId, baselineVersionId, targetVersionId) =>
      http(`/policies/${policyId}/versions/compare?baselineVersionId=${encodeURIComponent(baselineVersionId)}&targetVersionId=${encodeURIComponent(targetVersionId)}`),
    effectivePolicies: (projectId, environment) =>
      http(`/projects/${projectId}/effective-policies?environment=${encodeURIComponent(environment)}`),
    evaluateProject: (projectId, req) =>
      http(`/projects/${projectId}/policy-evaluations`, { method: "POST", body: JSON.stringify(req ?? {}) }),
    evaluations: (projectId) => http(`/projects/${projectId}/policy-evaluations`),
    simulate: (projectId, req) =>
      http(`/projects/${projectId}/policy-simulations`, { method: "POST", body: JSON.stringify(req) }),
    candidates: (projectId) => http(`/projects/${projectId}/deployment-candidates`),
    createCandidate: (projectId, req) =>
      http(`/projects/${projectId}/deployment-candidates`, { method: "POST", body: JSON.stringify(req ?? {}) }),
    evaluateCandidate: (candidateId, req) =>
      http(`/deployment-candidates/${candidateId}/evaluate`, { method: "POST", body: JSON.stringify(req ?? {}) }),
    candidateEligibility: (candidateId) => http(`/deployment-candidates/${candidateId}/eligibility`),
    evaluateProjectGate: (projectId, req) =>
      http(`/projects/${projectId}/policy-gates/evaluate`, { method: "POST", body: JSON.stringify(req ?? {}) }),
    decisions: (projectId) => http(`/projects/${projectId}/deployment-decisions`),
    exceptions: (projectId) => http(projectId ? `/projects/${projectId}/policy-exceptions` : "/policy-exceptions"),
    requestException: (req) => http("/policy-exceptions", { method: "POST", body: JSON.stringify(req) }),
    approveException: (exceptionId, comment) =>
      http(`/policy-exceptions/${exceptionId}/approve`, { method: "POST", body: JSON.stringify(comment ? { comment } : {}) }),
    rejectException: (exceptionId, comment) =>
      http(`/policy-exceptions/${exceptionId}/reject`, { method: "POST", body: JSON.stringify(comment ? { comment } : {}) }),
    revokeException: (exceptionId, comment) =>
      http(`/policy-exceptions/${exceptionId}/revoke`, { method: "POST", body: JSON.stringify(comment ? { comment } : {}) }),
    reviews: (projectId) => http(projectId ? `/projects/${projectId}/policy-reviews` : "/policy-reviews"),
    requestReview: (req) => http("/policy-reviews", { method: "POST", body: JSON.stringify(req) }),
    approveReview: (reviewId, comment) =>
      http(`/policy-reviews/${reviewId}/approve`, { method: "POST", body: JSON.stringify(comment ? { decision: "APPROVED", comment } : { decision: "APPROVED" }) }),
    rejectReview: (reviewId, comment) =>
      http(`/policy-reviews/${reviewId}/reject`, { method: "POST", body: JSON.stringify(comment ? { decision: "REJECTED", comment } : { decision: "REJECTED" }) }),
    revokeReview: (reviewId) => http(`/policy-reviews/${reviewId}/revoke`, { method: "POST" }),
    analytics: (projectId) => http(`/projects/${projectId}/policies/analytics`),
    orgAnalytics: () => http("/policies/analytics"),
  },
  reports: {
    list: () => http("/reports"),
    create: (r) => http("/reports", { method: "POST", body: JSON.stringify(r) }),
    download: (reportId) => httpDownload(`/reports/${encodeURIComponent(reportId)}/download`, `deployshield-report-${reportId}`),
    complianceControls: () => http("/reports/compliance-controls"),
  },
  artifacts: {
    listAll: () => http("/artifacts"),
    listProject: (projectId) => http(`/projects/${encodeURIComponent(projectId)}/artifacts`),
    register: (projectId, req) => http(`/projects/${encodeURIComponent(projectId)}/artifacts`, { method: "POST", body: JSON.stringify(req) }),
    detail: (artifactId) => http(`/artifacts/${encodeURIComponent(artifactId)}`),
    triggerScan: (artifactId) => http(`/artifacts/${encodeURIComponent(artifactId)}/scans`, { method: "POST" }),
    findings: (artifactId) => http(`/artifacts/${encodeURIComponent(artifactId)}/findings`),
    sbom: (artifactId) => http(`/artifacts/${encodeURIComponent(artifactId)}/sbom`),
    downloadSbom: (artifactId) => httpDownload(`/artifacts/${encodeURIComponent(artifactId)}/sbom/download`, `image-${artifactId}.cdx.json`),
    verifySignature: (artifactId, trustPolicyId) => http(`/artifacts/${encodeURIComponent(artifactId)}/verify-signature`, { method: "POST", body: JSON.stringify(trustPolicyId ? { trustPolicyId } : {}) }),
    verifyProvenance: (artifactId, trustPolicyId) => http(`/artifacts/${encodeURIComponent(artifactId)}/verify-provenance`, { method: "POST", body: JSON.stringify(trustPolicyId ? { trustPolicyId } : {}) }),
    evaluateGate: (artifactId, req) => http(`/artifacts/${encodeURIComponent(artifactId)}/evaluate-gate`, { method: "POST", body: JSON.stringify(req) }),
    listRegistries: () => http("/registries"),
    createRegistry: (req) => http("/registries", { method: "POST", body: JSON.stringify(req) }),
    testRegistry: (registryId) => http(`/registries/${encodeURIComponent(registryId)}/test`, { method: "POST" }),
    deleteRegistry: (registryId) => http(`/registries/${encodeURIComponent(registryId)}`, { method: "DELETE" }),
    listTrustPolicies: () => http("/trust-policies"),
    createTrustPolicy: (req) => http("/trust-policies", { method: "POST", body: JSON.stringify(req) }),
    revokeTrustPolicy: (trustPolicyId) => http(`/trust-policies/${encodeURIComponent(trustPolicyId)}/revoke`, { method: "POST" }),
  },
  kubernetes: {
    listClusters: () => http("/clusters"),
    registerCluster: (req) => http("/clusters", { method: "POST", body: JSON.stringify(req) }),
    rotateToken: (clusterId) => http(`/clusters/${encodeURIComponent(clusterId)}/rotate-token`, { method: "POST" }),
    updateMode: (clusterId, req) => http(`/clusters/${encodeURIComponent(clusterId)}/mode`, { method: "PATCH", body: JSON.stringify(req) }),
    listBindings: (clusterId) => http(`/clusters/${encodeURIComponent(clusterId)}/bindings`),
    upsertBinding: (clusterId, req) => http(`/clusters/${encodeURIComponent(clusterId)}/bindings`, { method: "POST", body: JSON.stringify(req) }),
    webhookManifest: (clusterId, webhookUrl, caBundle) => {
      const p = new URLSearchParams();
      if (webhookUrl) p.set("webhookUrl", webhookUrl);
      if (caBundle) p.set("caBundle", caBundle);
      const q = p.toString();
      return http(`/clusters/${encodeURIComponent(clusterId)}/webhook-manifest${q ? `?${q}` : ""}`);
    },
    listAdmissions: (clusterId) => http(clusterId ? `/admissions?clusterId=${encodeURIComponent(clusterId)}` : "/admissions"),
  },
  schedules: {
    list: () => http("/schedules"),
    create: (req) => http("/schedules", { method: "POST", body: JSON.stringify(req) }),
    toggle: (id, enabled) => http(`/schedules/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify({ enabled }) }),
    runNow: (id) => http(`/schedules/${encodeURIComponent(id)}/run`, { method: "POST" }),
    reassessments: () => http("/reassessments"),
    triggerReassessment: (projectId) => http(`/reassessments/run${projectId ? `?projectId=${encodeURIComponent(projectId)}` : ""}`, { method: "POST" }),
  },
  notifications: {
    list: () => http("/notifications"),
    markRead: (id) => http(`/notifications/${encodeURIComponent(id)}/read`, { method: "PATCH" }),
    markAllRead: () => http("/notifications/read-all", { method: "POST" }),
  },
  cicd: {
    listIntegrations: (projectId) => http(projectId ? `/integrations?projectId=${encodeURIComponent(projectId)}` : "/integrations"),
    getIntegration: (id) => http(`/integrations/${encodeURIComponent(id)}`),
    createIntegration: (req) => http("/integrations", { method: "POST", body: JSON.stringify(req) }),
    updateIntegration: (id, req) => http(`/integrations/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(req) }),
    enableIntegration: (id) => http(`/integrations/${encodeURIComponent(id)}/enable`, { method: "POST" }),
    disableIntegration: (id) => http(`/integrations/${encodeURIComponent(id)}/disable`, { method: "POST" }),
    deleteIntegration: (id) => http(`/integrations/${encodeURIComponent(id)}`, { method: "DELETE" }),
    listCredentials: (id) => http(`/integrations/${encodeURIComponent(id)}/credentials`),
    createCredential: (id, req) => http(`/integrations/${encodeURIComponent(id)}/credentials`, { method: "POST", body: JSON.stringify(req) }),
    rotateCredential: (id, credId) => http(`/integrations/${encodeURIComponent(id)}/credentials/${encodeURIComponent(credId)}/rotate`, { method: "POST" }),
    revokeCredential: (id, credId) => http(`/integrations/${encodeURIComponent(id)}/credentials/${encodeURIComponent(credId)}/revoke`, { method: "POST" }),
    configureWebhookSecret: (id, secret) => http(`/integrations/${encodeURIComponent(id)}/webhook-secret`, { method: "POST", body: JSON.stringify({ secret }) }),
    listWebhookDeliveries: (id) => http(`/integrations/${encodeURIComponent(id)}/webhook-deliveries`),
    listExecutions: (projectId) => http(projectId ? `/pipeline-executions?projectId=${encodeURIComponent(projectId)}` : "/pipeline-executions"),
    getExecution: (execId) => http(`/pipeline-executions/${encodeURIComponent(execId)}`),
    cancelExecution: (execId) => http(`/pipeline-executions/${encodeURIComponent(execId)}/cancel`, { method: "POST" }),
    analytics: () => http("/integrations/analytics"),
  },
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
    intelligenceHealth: () => http("/admin/intelligence-health"),
    intelligenceHistory: () => http("/admin/intelligence/history"),
    syncIntelligence: (provider) => {
      const q = provider ? `?provider=${encodeURIComponent(provider)}` : "";
      return http(`/admin/intelligence/sync${q}`, { method: "POST" });
    },
    createRiskProfile: (req) => http("/admin/risk-profiles", { method: "POST", body: JSON.stringify(req) }),
    activateRiskProfile: (profileId) => http(`/admin/risk-profiles/${encodeURIComponent(profileId)}/activate`, { method: "POST" }),
  },
};
