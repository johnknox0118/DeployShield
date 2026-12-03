export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" | "UNKNOWN";
export type FindingType = "VULNERABILITY" | "MISCONFIGURATION" | "SECRET" | "LICENSE" | "POLICY";
export type FindingStatus = "OPEN" | "ACCEPTED" | "RESOLVED" | "FALSE_POSITIVE";
export type Environment = "Development" | "Testing" | "Production";
export type Role = "Developer" | "Security Analyst" | "Reviewer" | "Administrator";
export type GateResult = "PASS" | "WARN" | "FAIL";

export interface Finding {
  id: string; projectId: string; scanId: string; title: string; description?: string;
  type: FindingType; severity: Severity; originalSeverity?: string; source: string;
  scannerName?: string; scannerVersion?: string; ruleId?: string;
  resource?: string; filePath?: string;
  lineStart?: number; lineEnd?: number; cve?: string; policyId?: string; packageName?: string;
  installedVersion?: string; fixedVersion?: string; contextScore?: number; status: FindingStatus;
  fixAvailable?: boolean; firstSeen: string; lastSeen: string;
  environment?: Environment; evidence?: string; remediation?: string;
  referenceUrls?: string[]; confidenceNote?: string;
  factors?: string[]; relatedNodes?: string[];
}
export interface Project {
  id: string; name: string; description?: string; environment: Environment; repoType: "ZIP" | "Local" | "Git" | "Container";
  technology: string; latestScan?: string; riskScore: number; critical: number; high: number; medium: number; low: number;
  gate: GateResult; updatedAt: string; status: "Active" | "Archived"; sourceCount?: number;
}
export interface ScanSummary {
  id: string; projectId: string; projectName: string; sourceId?: string; sourceLabel?: string;
  status: "COMPLETED" | "RUNNING" | "FAILED" | "CANCELLED";
  lifecycleState?: "QUEUED" | "RUNNING" | "COMPLETED" | "FAILED" | "CANCELLED" | "TIMED_OUT";
  currentStage?: string; progress?: number; startedAt: string; completedAt?: string; durationMs?: number;
  findings: number; criticalCount?: number; highCount?: number; mediumCount?: number; lowCount?: number; infoCount?: number;
  scanners: string[]; environment: Environment; policyProfile?: string;
  scannerVersion?: string; dbVersion?: string; errorCode?: string; errorMessage?: string;
}
export type SourceType = "ZIP" | "GIT";
export type SourceFileCategory = "CONTAINER" | "DEPENDENCY" | "CI_CD" | "IAC" | "ENV_CONFIG" | "SBOM" | "OTHER";
export interface SourceFileItem {
  id: string; sourceId: string; relativePath: string; fileName: string; fileExtension?: string;
  category: SourceFileCategory; sizeBytes: number; sha256Digest: string;
}
/** A scan source attached to a project. Returned by the backend after upload / repository connection. */
export interface ProjectSource {
  id: string; projectId: string; type: SourceType; /** ZIP file name or repository URL */ label: string;
  sizeBytes?: number; status: "RECEIVED" | "READY" | "REJECTED"; createdAt: string;
  originalFilename?: string; repositoryUrl?: string; commitSha?: string; fileCount?: number;
  extractedSizeBytes?: number; lifecycleState?: "PENDING" | "PROCESSING" | "READY" | "FAILED" | "DELETING";
  failureReason?: string; sha256Digest?: string;
  /** true only for mock-adapter sources */ mock?: boolean;
}
export interface ProjectSourceResponse { source: ProjectSource; message?: string }
export interface ScanRequest { projectId: string; sourceId: string; scanners: string[]; environment: Environment; policyProfile: string }
export type BackendStatus = "demo" | "checking" | "connected" | "unavailable";
export interface HealthResponse { status: "UP" | "DOWN" | "DEGRADED"; version?: string; checkedAt?: string }
export interface ScanEvent {
  scanId: string; timestamp: string;
  type: "SCAN_STARTED" | "STAGE_STARTED" | "STAGE_PROGRESS" | "FINDING_DISCOVERED" | "STAGE_COMPLETED" | "SCAN_COMPLETED" | "SCAN_FAILED" | "SCAN_CANCELLED";
  stage?: string; progress?: number; message?: string; findingId?: string;
}
export interface SbomComponent { name: string; version: string; ecosystem: string; dependencyType: "direct" | "transitive"; license: string; vulnerabilities: number; fixStatus: "Fix available" | "No fix" | "Not affected"; parent?: string }
export interface Sbom { components: SbomComponent[]; format: "CycloneDX"; specVersion?: string; generatedAt?: string; componentCount?: number; sha256Digest?: string; scanId?: string; scannerVersion?: string }
export interface ScannerHealthItem {
  name: string; status: "Not connected" | "Connected"; version?: string; updatedAt?: string;
  available?: boolean; dbAvailable?: boolean; dbVersion?: string; dbUpdatedAt?: string;
  cacheReady?: boolean; workerStatus?: string; queueSize?: number; runningCount?: number;
  lastSuccessfulScanAt?: string; errorMessage?: string;
}
export interface GraphNode { id: string; label: string; type: "internet" | "endpoint" | "service" | "container" | "dependency" | "secret" | "identity" | "database" | "file" | "finding"; risk: "critical" | "high" | "medium" | "low" | "none"; detail?: string }
export interface GraphEdge { id: string; source: string; target: string; type: "exposes" | "contains" | "depends_on" | "connects_to" | "uses_secret" | "has_permission" | "affected_by" }
export interface SecurityGraph { nodes: GraphNode[]; edges: GraphEdge[] }
export interface RiskFactors { findingId: string; title: string; baseRisk: number; contextualRisk: number; exposure: number; privilege: number; sensitivity: number; environment: number; fixAvailability: number; policyImportance: number; explanation: string }
export interface RemediationAction { id: string; findingId: string; title: string; severity: Severity; recommendation: string; scoreDelta: number; effort: "Low" | "Medium" | "High"; policy: string; verification: string; state: "prioritized" | "planned" | "completed" }
export interface Policy { id: string; name: string; description: string; severity: Severity; blocking: boolean; environment: Environment | "All"; threshold: number; enabled: boolean }
export interface GateRuleResult { policyId: string; name: string; passed: boolean; blocking: boolean; evidence: string }
export interface GateEvaluation { result: GateResult; environment: Environment; projectId: string; latestScan: string; rules: GateRuleResult[]; explanation: string }
export interface ReportItem { id: string; name: string; format: "PDF" | "JSON" | "CSV"; createdAt: string; projectId: string }
export interface NotificationItem { id: string; type: "Scan complete" | "New critical finding" | "Policy failed" | "Security regression" | "Remediation verified"; severity: Severity; projectId: string; message: string; read: boolean; at: string }
export interface AuditEvent { id: string; time: string; actor: string; action: string; resource: string; project: string; result: "Success" | "Denied" }
export interface AdminUser { id: string; name: string; email: string; role: Role; active: boolean }
export interface VersionEntry { version: string; scanDate: string; riskScore: number; critical: number; gate: GateResult; newFindings: string[]; resolved: string[]; regressions: string[] }
export interface DashboardData { posture: number; counts: Record<"critical" | "high" | "medium" | "low", number>; trend: { date: string; score: number }[]; byType: { type: string; count: number }[]; remediationProgress: number; regression?: string }
export interface AuthUser { id: string; name: string; email: string; role: Role; demo: boolean }
