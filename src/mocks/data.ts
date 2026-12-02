// ALL DATA IN THIS FILE IS FICTIONAL DEMO DATA. Never import outside services/adapters.
import type * as T from "@/types";

export const projects: T.Project[] = [
  { id: "p1", name: "payments-api", environment: "Production", repoType: "Container", technology: "Java / Spring", latestScan: "2026-11-28", riskScore: 78, critical: 3, high: 6, medium: 9, low: 4, gate: "FAIL", updatedAt: "2026-11-28", status: "Active" },
  { id: "p2", name: "web-storefront", environment: "Testing", repoType: "Git", technology: "Node / React", latestScan: "2026-11-27", riskScore: 52, critical: 1, high: 4, medium: 7, low: 8, gate: "WARN", updatedAt: "2026-11-27", status: "Active" },
  { id: "p3", name: "ml-inference", environment: "Development", repoType: "ZIP", technology: "Python", latestScan: "2026-11-25", riskScore: 31, critical: 0, high: 2, medium: 5, low: 6, gate: "PASS", updatedAt: "2026-11-25", status: "Active" },
  { id: "p4", name: "legacy-batch", environment: "Production", repoType: "Local", technology: "Java", latestScan: "2026-10-30", riskScore: 66, critical: 2, high: 5, medium: 3, low: 1, gate: "FAIL", updatedAt: "2026-10-30", status: "Archived" },
];

const mk = (id: string, p: Partial<T.Finding>): T.Finding => ({
  id, projectId: "p1", scanId: "s1", title: "", type: "VULNERABILITY", severity: "MEDIUM", source: "Mock scanner",
  status: "OPEN", firstSeen: "2026-11-20", lastSeen: "2026-11-28", environment: "Production", ...p,
});
export const findings: T.Finding[] = [
  mk("F-1001", { title: "Example: remote code execution in logging library", severity: "CRITICAL", cve: "CVE-DEMO-0001", packageName: "log-core", installedVersion: "2.14.0", fixedVersion: "2.17.1", resource: "container/payments-api", filePath: "pom.xml", lineStart: 42, contextScore: 96, fixAvailable: true, evidence: "Mock evidence: log-core 2.14.0 declared in pom.xml (demo data).", factors: ["Internet-exposed endpoint", "Runs as root", "Handles payment data"], relatedNodes: ["n-api", "n-log", "n-f1"], description: "Example finding describing a fictional RCE issue. Not a real scan result." }),
  mk("F-1002", { title: "Example: container runs as root", type: "MISCONFIGURATION", severity: "HIGH", policyId: "POL-NONROOT", resource: "Dockerfile", filePath: "Dockerfile", lineStart: 1, lineEnd: 1, contextScore: 84, fixAvailable: true, evidence: "Mock evidence: no USER instruction found (demo data).", factors: ["Production environment", "Privileged execution"], relatedNodes: ["n-api"] }),
  mk("F-1003", { title: "Example: hardcoded API token", type: "SECRET", severity: "CRITICAL", policyId: "POL-SECRETS", resource: "config/app.yml", filePath: "config/app.yml", lineStart: 18, contextScore: 92, fixAvailable: true, evidence: "Mock evidence: token-like string 'DEMO-TOKEN-XXXX' (fictional).", factors: ["Secret grants database access"], relatedNodes: ["n-secret", "n-db"] }),
  mk("F-1004", { title: "Example: outdated HTTP parser", severity: "HIGH", cve: "CVE-DEMO-0002", packageName: "http-parse", installedVersion: "1.9.2", fixedVersion: "1.9.8", contextScore: 71, fixAvailable: true, relatedNodes: ["n-api"], factors: ["Reachable from public endpoint"] }),
  mk("F-1005", { title: "Example: database port publicly reachable", type: "MISCONFIGURATION", severity: "CRITICAL", policyId: "POL-DB-PUBLIC", resource: "k8s/db-service.yaml", filePath: "k8s/db-service.yaml", lineStart: 12, contextScore: 90, fixAvailable: true, relatedNodes: ["n-db", "n-net"], factors: ["Sensitive data store", "Public exposure"] }),
  mk("F-1006", { title: "Example: unmaintained YAML library", severity: "MEDIUM", cve: "CVE-DEMO-0003", packageName: "yaml-lite", installedVersion: "0.8.1", contextScore: 40, fixAvailable: false, relatedNodes: ["n-api"] }),
  mk("F-1007", { title: "Example: copyleft license in dependency", type: "LICENSE", severity: "LOW", packageName: "gpl-widget", installedVersion: "3.0.0", contextScore: 22, fixAvailable: false, projectId: "p2", environment: "Testing" }),
  mk("F-1008", { title: "Example: no resource limits set", type: "MISCONFIGURATION", severity: "MEDIUM", policyId: "POL-LIMITS", resource: "k8s/deploy.yaml", contextScore: 48, fixAvailable: true, projectId: "p2", environment: "Testing", status: "ACCEPTED" }),
  mk("F-1009", { title: "Example: prototype pollution in utility", severity: "HIGH", cve: "CVE-DEMO-0004", packageName: "obj-merge", installedVersion: "4.1.0", fixedVersion: "4.1.2", contextScore: 66, fixAvailable: true, projectId: "p2", environment: "Testing" }),
  mk("F-1010", { title: "Example: unapproved base image", type: "POLICY", severity: "MEDIUM", policyId: "POL-BASEIMG", resource: "Dockerfile", contextScore: 44, fixAvailable: true, projectId: "p3", environment: "Development", status: "RESOLVED" }),
];

export const sbom: T.Sbom = { format: "CycloneDX", components: [
  { name: "spring-core", version: "6.0.9", ecosystem: "maven", dependencyType: "direct", license: "Apache-2.0", vulnerabilities: 0, fixStatus: "Not affected" },
  { name: "log-core", version: "2.14.0", ecosystem: "maven", dependencyType: "direct", license: "Apache-2.0", vulnerabilities: 1, fixStatus: "Fix available" },
  { name: "http-parse", version: "1.9.2", ecosystem: "maven", dependencyType: "transitive", parent: "spring-core", license: "MIT", vulnerabilities: 1, fixStatus: "Fix available" },
  { name: "yaml-lite", version: "0.8.1", ecosystem: "maven", dependencyType: "transitive", parent: "spring-core", license: "MIT", vulnerabilities: 1, fixStatus: "No fix" },
  { name: "gpl-widget", version: "3.0.0", ecosystem: "npm", dependencyType: "direct", license: "GPL-3.0", vulnerabilities: 0, fixStatus: "Not affected" },
  { name: "obj-merge", version: "4.1.0", ecosystem: "npm", dependencyType: "transitive", parent: "gpl-widget", license: "ISC", vulnerabilities: 1, fixStatus: "Fix available" },
  { name: "json-util", version: "2.3.1", ecosystem: "maven", dependencyType: "direct", license: "Apache-2.0", vulnerabilities: 0, fixStatus: "Not affected" },
  { name: "crypto-lite", version: "1.2.0", ecosystem: "maven", dependencyType: "transitive", parent: "json-util", license: "BSD-3-Clause", vulnerabilities: 0, fixStatus: "Not affected" },
] };

export const graph: T.SecurityGraph = {
  nodes: [
    { id: "n-net", label: "Internet", type: "internet", risk: "none" },
    { id: "n-ep", label: "POST /pay", type: "endpoint", risk: "high", detail: "Public endpoint (mock)" },
    { id: "n-api", label: "payments-api", type: "service", risk: "critical", detail: "Service in mock topology" },
    { id: "n-ctr", label: "api-container", type: "container", risk: "high", detail: "Runs as root (mock)" },
    { id: "n-log", label: "log-core 2.14.0", type: "dependency", risk: "critical" },
    { id: "n-f1", label: "CVE-DEMO-0001", type: "finding", risk: "critical" },
    { id: "n-secret", label: "API token", type: "secret", risk: "critical" },
    { id: "n-id", label: "svc-account", type: "identity", risk: "medium" },
    { id: "n-db", label: "orders-db", type: "database", risk: "high" },
    { id: "n-file", label: "config/app.yml", type: "file", risk: "medium" },
    { id: "n-lib2", label: "yaml-lite", type: "dependency", risk: "low" },
  ],
  edges: [
    { id: "e1", source: "n-net", target: "n-ep", type: "exposes" },
    { id: "e2", source: "n-ep", target: "n-api", type: "connects_to" },
    { id: "e3", source: "n-ctr", target: "n-api", type: "contains" },
    { id: "e4", source: "n-api", target: "n-log", type: "depends_on" },
    { id: "e5", source: "n-log", target: "n-f1", type: "affected_by" },
    { id: "e6", source: "n-api", target: "n-secret", type: "uses_secret" },
    { id: "e7", source: "n-file", target: "n-secret", type: "contains" },
    { id: "e8", source: "n-secret", target: "n-db", type: "has_permission" },
    { id: "e9", source: "n-api", target: "n-db", type: "connects_to" },
    { id: "e10", source: "n-id", target: "n-db", type: "has_permission" },
    { id: "e11", source: "n-api", target: "n-lib2", type: "depends_on" },
    { id: "e12", source: "n-ctr", target: "n-id", type: "uses_secret" },
  ],
};

export const risk: T.RiskFactors[] = [
  { findingId: "F-1001", title: "Example: remote code execution in logging library", baseRisk: 90, contextualRisk: 96, exposure: 95, privilege: 80, sensitivity: 90, environment: 100, fixAvailability: 70, policyImportance: 95, explanation: "Base severity is amplified because the affected service is internet-exposed, runs with elevated privilege and handles sensitive data in a production environment." },
  { findingId: "F-1005", title: "Example: database port publicly reachable", baseRisk: 85, contextualRisk: 90, exposure: 100, privilege: 40, sensitivity: 95, environment: 100, fixAvailability: 80, policyImportance: 90, explanation: "Direct public exposure of a sensitive data store raises contextual risk above the base severity." },
  { findingId: "F-1006", title: "Example: unmaintained YAML library", baseRisk: 50, contextualRisk: 40, exposure: 20, privilege: 20, sensitivity: 30, environment: 60, fixAvailability: 10, policyImportance: 30, explanation: "Not reachable from public paths in the mock topology; contextual risk is lower than base severity." },
];

export const remediation: T.RemediationAction[] = [
  { id: "R-1", findingId: "F-1001", title: "Upgrade log-core to 2.17.1", severity: "CRITICAL", recommendation: "Bump dependency version and rebuild image.", scoreDelta: 18, effort: "Low", policy: "No critical vulnerabilities", verification: "Re-run scan; confirm CVE-DEMO-0001 absent", state: "prioritized" },
  { id: "R-2", findingId: "F-1003", title: "Move API token to secret manager", severity: "CRITICAL", recommendation: "Remove token from config/app.yml and inject at runtime.", scoreDelta: 16, effort: "Medium", policy: "No hardcoded secrets", verification: "Secret scan returns clean", state: "prioritized" },
  { id: "R-3", findingId: "F-1005", title: "Restrict database service to cluster network", severity: "CRITICAL", recommendation: "Change service type to ClusterIP and add network policy.", scoreDelta: 14, effort: "Medium", policy: "Database not publicly exposed", verification: "Config scan passes POL-DB-PUBLIC", state: "prioritized" },
  { id: "R-4", findingId: "F-1002", title: "Add non-root USER to Dockerfile", severity: "HIGH", recommendation: "Create unprivileged user and switch with USER.", scoreDelta: 9, effort: "Low", policy: "Container must run non-root", verification: "Config scan passes POL-NONROOT", state: "planned" },
  { id: "R-5", findingId: "F-1004", title: "Upgrade http-parse to 1.9.8", severity: "HIGH", recommendation: "Update transitive dependency via parent override.", scoreDelta: 7, effort: "Low", policy: "No critical vulnerabilities", verification: "Re-run SBOM + vuln scan", state: "planned" },
  { id: "R-6", findingId: "F-1010", title: "Switch to approved base image", severity: "MEDIUM", recommendation: "Use organization-approved base image.", scoreDelta: 4, effort: "Low", policy: "Approved base image", verification: "Policy gate evaluation", state: "completed" },
];

export const policies: T.Policy[] = [
  { id: "POL-CRIT", name: "No critical vulnerabilities", description: "Block when critical vulnerabilities exceed threshold.", severity: "CRITICAL", blocking: true, environment: "Production", threshold: 0, enabled: true },
  { id: "POL-SECRETS", name: "No hardcoded secrets", description: "Fail on any detected secret.", severity: "CRITICAL", blocking: true, environment: "All", threshold: 0, enabled: true },
  { id: "POL-NONROOT", name: "Container must run non-root", description: "Containers must define a non-root user.", severity: "HIGH", blocking: true, environment: "Production", threshold: 0, enabled: true },
  { id: "POL-BASEIMG", name: "Approved base image", description: "Base image must come from the approved list.", severity: "MEDIUM", blocking: false, environment: "All", threshold: 0, enabled: true },
  { id: "POL-LIMITS", name: "Resource limits required", description: "CPU and memory limits must be declared.", severity: "MEDIUM", blocking: false, environment: "Testing", threshold: 0, enabled: true },
  { id: "POL-DB-PUBLIC", name: "Database not publicly exposed", description: "Data stores must not be internet reachable.", severity: "CRITICAL", blocking: true, environment: "All", threshold: 0, enabled: true },
];

export const notifications: T.NotificationItem[] = [
  { id: "N1", type: "New critical finding", severity: "CRITICAL", projectId: "p1", message: "Mock finding F-1001 added to payments-api.", read: false, at: "2026-11-28 09:12" },
  { id: "N2", type: "Policy failed", severity: "HIGH", projectId: "p1", message: "Demo policy gate FAIL for payments-api (Production).", read: false, at: "2026-11-28 09:14" },
  { id: "N3", type: "Scan complete", severity: "INFO", projectId: "p2", message: "Demo scan of web-storefront completed.", read: true, at: "2026-11-27 17:40" },
  { id: "N4", type: "Security regression", severity: "MEDIUM", projectId: "p2", message: "Risk score rose from 44 to 52 (mock).", read: false, at: "2026-11-27 17:41" },
  { id: "N5", type: "Remediation verified", severity: "LOW", projectId: "p3", message: "Approved base image fix verified (mock).", read: true, at: "2026-11-25 11:03" },
];

export const audit: T.AuditEvent[] = [
  { id: "A1", time: "2026-11-28 09:10", actor: "demo.dev@example.test", action: "Started scan", resource: "payments-api", project: "payments-api", result: "Success" },
  { id: "A2", time: "2026-11-28 09:15", actor: "demo.analyst@example.test", action: "Evaluated policy gate", resource: "Production profile", project: "payments-api", result: "Success" },
  { id: "A3", time: "2026-11-27 16:02", actor: "demo.dev@example.test", action: "Edit policy", resource: "POL-CRIT", project: "-", result: "Denied" },
];

export const users: T.AdminUser[] = [
  { id: "u1", name: "Demo Developer", email: "demo.dev@example.test", role: "Developer", active: true },
  { id: "u2", name: "Demo Analyst", email: "demo.analyst@example.test", role: "Security Analyst", active: true },
  { id: "u3", name: "Demo Reviewer", email: "demo.reviewer@example.test", role: "Reviewer", active: true },
  { id: "u4", name: "Demo Admin", email: "demo.admin@example.test", role: "Administrator", active: true },
];

export const history: T.VersionEntry[] = [
  { version: "v1.0", scanDate: "2026-10-02", riskScore: 41, critical: 0, gate: "PASS", newFindings: [], resolved: [], regressions: [] },
  { version: "v1.1", scanDate: "2026-10-20", riskScore: 58, critical: 1, gate: "WARN", newFindings: ["F-1004", "F-1006"], resolved: [], regressions: ["Approved base image"] },
  { version: "v1.2", scanDate: "2026-11-28", riskScore: 78, critical: 3, gate: "FAIL", newFindings: ["F-1001", "F-1003", "F-1005"], resolved: ["F-0990"], regressions: ["No critical vulnerabilities", "No hardcoded secrets"] },
];

export const dashboard: T.DashboardData = {
  posture: 62, counts: { critical: 6, high: 17, medium: 24, low: 19 }, remediationProgress: 38,
  regression: "payments-api risk score rose 41 → 78 across the last 3 demo versions.",
  trend: [["Oct 1", 48], ["Oct 15", 52], ["Nov 1", 58], ["Nov 10", 55], ["Nov 20", 61], ["Nov 28", 62]].map(([date, score]) => ({ date: date as string, score: score as number })),
  byType: [{ type: "Vulnerability", count: 28 }, { type: "Misconfiguration", count: 21 }, { type: "Secret", count: 6 }, { type: "License", count: 7 }, { type: "Policy", count: 4 }],
};

export const scans: T.ScanSummary[] = [
  { id: "s1", projectId: "p1", projectName: "payments-api", status: "COMPLETED", startedAt: "2026-11-28 09:10", findings: 22, scanners: ["Vulnerabilities", "Misconfigurations", "Secrets", "SBOM"], environment: "Production" },
  { id: "s2", projectId: "p2", projectName: "web-storefront", status: "COMPLETED", startedAt: "2026-11-27 17:30", findings: 20, scanners: ["Vulnerabilities", "SBOM"], environment: "Testing" },
  { id: "s3", projectId: "p3", projectName: "ml-inference", status: "FAILED", startedAt: "2026-11-25 10:55", findings: 0, scanners: ["Secrets"], environment: "Development" },
];

export const STAGES = ["Initialize", "Prepare target", "Analyze dependencies", "Vulnerability scan", "Configuration scan", "Secret scan", "SBOM generation", "Policy evaluation", "Risk analysis", "Report generation"];
