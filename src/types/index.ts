export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" | "UNKNOWN";
export type FindingType = "VULNERABILITY" | "MISCONFIGURATION" | "SECRET" | "LICENSE" | "POLICY";
export type FindingStatus = "OPEN" | "UNDER_REVIEW" | "REVIEWED" | "ACCEPTED" | "RESOLVED" | "FALSE_POSITIVE";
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
  comparisonKey?: string; purl?: string; cvssVersion?: string; cvssBaseScore?: number;
  cvssVector?: string; cvssAuthority?: string; cweIds?: string[]; vulnAliases?: string[];
  fixState?: string; advisoryStatus?: string; epssProbability?: number; epssPercentile?: number;
  kevListed?: boolean;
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
export interface SbomComponent {
  id?: string; name: string; version: string; ecosystem: string;
  dependencyType: "direct" | "transitive" | "unknown";
  license: string; vulnerabilities: number;
  fixStatus: string; parent?: string;
  purl?: string; bomRef?: string; cpe?: string; componentType?: string;
  groupName?: string; supplier?: string; licenseSource?: string;
  relationshipConfidence?: string; dependencyDepth?: number; sourceLocation?: string;
}
export interface Sbom {
  components: SbomComponent[]; format: "CycloneDX"; specVersion?: string;
  generatedAt?: string; componentCount?: number; sha256Digest?: string;
  scanId?: string; scannerVersion?: string; artifactId?: string;
  serialNumber?: string; toolSummary?: string; dependencyEdgesCount?: number;
  incompleteGraph?: boolean; unmatchedVulnerabilityCount?: number;
}
export interface ScannerHealthItem {
  name: string; status: "Not connected" | "Connected"; version?: string; updatedAt?: string;
  available?: boolean; dbAvailable?: boolean; dbVersion?: string; dbUpdatedAt?: string;
  cacheReady?: boolean; workerStatus?: string; queueSize?: number; runningCount?: number;
  lastSuccessfulScanAt?: string; errorMessage?: string;
}
export interface GraphNode { id: string; label: string; type: "internet" | "endpoint" | "service" | "container" | "dependency" | "secret" | "identity" | "database" | "file" | "finding"; risk: "critical" | "high" | "medium" | "low" | "none"; detail?: string }
export interface GraphEdge { id: string; source: string; target: string; type: string; certainty?: string }
export interface SecurityGraph { nodes: GraphNode[]; edges: GraphEdge[] }
export interface RiskFactors { findingId: string; title: string; baseRisk: number; contextualRisk: number; exposure: number; privilege: number; sensitivity: number; environment: number; fixAvailability: number; policyImportance: number; explanation: string }
export interface RemediationAction { id: string; findingId: string; title: string; severity: Severity; recommendation: string; scoreDelta: number; effort: "Low" | "Medium" | "High"; policy: string; verification: string; state: "prioritized" | "planned" | "completed" }
export interface Policy { id: string; name: string; description: string; severity: Severity; blocking: boolean; environment: Environment | "All"; threshold: number; enabled: boolean }
export interface GateRuleResult { policyId: string; name: string; passed: boolean; blocking: boolean; evidence: string }
export interface GateEvaluation { result: GateResult; environment: Environment; projectId: string; latestScan: string; rules: GateRuleResult[]; explanation: string }
export interface ReportItem { id: string; name: string; format: "PDF" | "JSON" | "CSV"; createdAt: string; projectId: string }
export interface NotificationItem { id: string; type: string; severity: Severity; projectId: string; message: string; read: boolean; at: string }
export interface AuditEvent { id: string; time: string; actor: string; action: string; resource: string; project: string; result: "Success" | "Denied" }
export interface AdminUser { id: string; name: string; email: string; role: Role; active: boolean }
export interface VersionEntry { version: string; scanDate: string; riskScore: number; critical: number; gate: GateResult; newFindings: string[]; resolved: string[]; regressions: string[] }
export interface DashboardData { posture: number; counts: Record<"critical" | "high" | "medium" | "low", number>; trend: { date: string; score: number }[]; byType: { type: string; count: number }[]; remediationProgress: number; regression?: string }
export interface AuthUser { id: string; name: string; email: string; role: Role; demo: boolean }

export interface FindingReviewRequest {
  status: FindingStatus;
  justification?: string;
  scope?: string;
  expiresAt?: string;
}

export interface FindingReviewHistoryItem {
  id: string;
  findingId: string;
  reviewerEmail: string;
  fromStatus: string;
  toStatus: string;
  justification?: string;
  scope?: string;
  expiresAt?: string;
  reviewedAt: string;
}

export interface FindingIntelligence {
  findingId: string;
  cveId?: string;
  scannerSeverity?: string;
  externalSeverity?: string;
  advisoryStatus?: string;
  description?: string;
  publishedAt?: string;
  lastModifiedAt?: string;
  cvssVersion?: string;
  cvssBaseScore?: number;
  cvssVector?: string;
  cvssAuthority?: string;
  cweIds?: string[];
  aliases?: string[];
  referenceUrls?: string[];
  affectedPackage?: string;
  installedVersion?: string;
  fixedVersions?: string[];
  fixState?: string;
  epssProbability?: number;
  epssPercentile?: number;
  epssDate?: string;
  epssExplanation?: string;
  kevStatus: string;
  kevDetail?: {
    vendor?: string;
    product?: string;
    vulnerabilityName?: string;
    dateAdded?: string;
    requiredAction?: string;
    catalogDueDate?: string;
    catalogDueDateNote?: string;
    knownRansomwareUse?: string;
    notes?: string;
    sourceReference?: string;
  };
  intelligenceSource?: string;
  freshnessStatus: string;
  retrievedAt?: string;
  providerRecords?: {
    provider: string;
    externalId?: string;
    status: string;
    severity?: string;
    cvssVersion?: string;
    cvssBaseScore?: number;
    cvssAuthority?: string;
    retrievedAt?: string;
    freshnessStatus?: string;
    sourceReference?: string;
  }[];
}

export interface IntelligenceHealthItem {
  providerKey: string;
  displayName: string;
  available: boolean;
  freshnessStatus: string;
  providerVersion?: string;
  lastSyncStartedAt?: string;
  lastSyncSucceededAt?: string;
  lastError?: string;
  recordCount: number;
  attributionNotice?: string;
}

export interface IntelligenceSyncHistoryItem {
  id: string;
  providerKey: string;
  triggerType: string;
  status: string;
  recordsUpdated: number;
  durationMs?: number;
  errorMessage?: string;
  triggeredByUserId?: string;
  startedAt: string;
  completedAt?: string;
}

export interface SbomArtifactSummary {
  id: string;
  projectId: string;
  scanId: string;
  format: string;
  specVersion?: string;
  serialNumber?: string;
  toolSummary?: string;
  componentCount: number;
  dependencyEdgesCount: number;
  incompleteGraph: boolean;
  sha256Digest: string;
  scannerVersion?: string;
  generatedAt: string;
}

export interface SbomComponentDetail {
  id: string;
  name: string;
  version: string;
  ecosystem: string;
  groupName?: string;
  purl?: string;
  bomRef?: string;
  cpe?: string;
  componentType?: string;
  supplier?: string;
  dependencyType: "direct" | "transitive" | "unknown";
  relationshipConfidence?: string;
  dependencyDepth?: number;
  parent?: string;
  license: string;
  licenseSource?: string;
  fixStatus?: string;
  hashes?: string[];
  externalReferences?: string[];
  shortestPathFromRoot?: string[];
  vulnerabilities: {
    findingId: string;
    cveId?: string;
    title: string;
    severity: string;
    installedVersion?: string;
    fixedVersion?: string;
    fixState?: string;
    advisoryStatus?: string;
    matchMethod?: string;
    matchConfidence?: string;
    sourceLocation?: string;
  }[];
}

export interface DependencyGraphData {
  scanId: string;
  totalComponents: number;
  displayedNodes: number;
  totalEdges: number;
  incompleteGraph: boolean;
  hasCycles: boolean;
  truncated: boolean;
  limitationsNote?: string;
  nodes: {
    id: string;
    bomRef?: string;
    name: string;
    version: string;
    ecosystem: string;
    dependencyType: "direct" | "transitive" | "unknown";
    license: string;
    vulnerabilities: number;
    fixStatus?: string;
    depth?: number;
    sharedDependency: boolean;
    root: boolean;
    shortestPathFromRoot?: string[];
  }[];
  edges: {
    id: string;
    source: string;
    target: string;
    relationshipType: string;
  }[];
}

export interface LicenseInventoryData {
  scanId?: string;
  totalComponents: number;
  unknownLicenseCount: number;
  policyDisclaimer: string;
  distribution: {
    license: string;
    licenseSource?: string;
    componentCount: number;
    unknownLicense: boolean;
  }[];
  components: SbomComponent[];
}

export interface ScanComparisonData {
  projectId: string;
  baselineScan: {
    scanId: string;
    status: string;
    lifecycleState?: string;
    startedAt: string;
    completedAt?: string;
    scanners?: string;
    scannerVersion?: string;
    dbVersion?: string;
    sourceId?: string;
    sourceSha256?: string;
    findingsCount: number;
  };
  targetScan: {
    scanId: string;
    status: string;
    lifecycleState?: string;
    startedAt: string;
    completedAt?: string;
    scanners?: string;
    scannerVersion?: string;
    dbVersion?: string;
    sourceId?: string;
    sourceSha256?: string;
    findingsCount: number;
  };
  comparisonIncomplete: boolean;
  limitations: string[];
  newFindingsCount: number;
  noLongerDetectedCount: number;
  persistentFindingsCount: number;
  changedFindingsCount: number;
  addedComponentsCount: number;
  removedComponentsCount: number;
  updatedComponentsCount: number;
  newlyDetected: {
    findingId?: string;
    comparisonKey: string;
    title: string;
    type: string;
    severity: string;
    cve?: string;
    ruleId?: string;
    packageName?: string;
    installedVersion?: string;
    filePath?: string;
    note?: string;
  }[];
  noLongerDetected: {
    findingId?: string;
    comparisonKey: string;
    title: string;
    type: string;
    severity: string;
    cve?: string;
    ruleId?: string;
    packageName?: string;
    installedVersion?: string;
    filePath?: string;
    note?: string;
  }[];
  persistent: {
    findingId?: string;
    comparisonKey: string;
    title: string;
    type: string;
    severity: string;
    cve?: string;
    ruleId?: string;
    packageName?: string;
    installedVersion?: string;
    filePath?: string;
    note?: string;
  }[];
  changedFindings: {
    comparisonKey: string;
    title: string;
    cve?: string;
    baselineSeverity?: string;
    targetSeverity?: string;
    baselinePackageVersion?: string;
    targetPackageVersion?: string;
    severityChanged: boolean;
    packageVersionChanged: boolean;
    evidenceChanged: boolean;
  }[];
  addedComponents: { name: string; version: string; ecosystem: string; purl?: string }[];
  removedComponents: { name: string; version: string; ecosystem: string; purl?: string }[];
  updatedComponents: { name: string; ecosystem: string; baselineVersion: string; targetVersion: string }[];
}

export interface SupplyChainAnalyticsData {
  scope: string;
  projectId?: string;
  scanId?: string;
  totalFindings: number;
  severityDistribution: Record<string, number>;
  cveFindings: number;
  configurationFindings: number;
  secretFindings: number;
  kevListedCount: number;
  kevCatalogStatus: string;
  epssCoveredCount: number;
  epssCoveragePercent: number;
  fixAvailableCount: number;
  noFixReportedCount: number;
  fixUnavailableCount: number;
  totalComponents: number;
  vulnerableComponents: number;
  directDependencies: number;
  transitiveDependencies: number;
  unknownDependencies: number;
  unknownLicenseCount: number;
  latestComparison?: {
    baselineScanId: string;
    targetScanId: string;
    newFindings: number;
    persistentFindings: number;
    noLongerDetectedFindings: number;
    comparisonIncomplete: boolean;
  };
  historicalTrends: {
    scanId: string;
    projectId: string;
    projectName: string;
    completedAt: string;
    totalFindings: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  }[];
}

export type RiskClassification = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "MINIMAL" | "INSUFFICIENT_CONTEXT";
export type RiskEvidenceState = "KNOWN" | "UNKNOWN" | "NOT_APPLICABLE" | "STALE" | "CONFLICTING";

export interface RiskFactorBreakdown {
  factorKey: string;
  factorLabel: string;
  state: RiskEvidenceState;
  normalizedValue?: number;
  weight: number;
  weightedContribution: number;
  evidenceSource?: string;
  evidenceReference?: string;
  evidenceTimestamp?: string;
  reason: string;
}

export interface FindingCorrelationLink {
  correlationMethod: string;
  confidence: string;
  serviceName?: string;
  sbomComponentId?: string;
  rationale: string;
}

export interface FindingRiskAssessment {
  id: string;
  runId: string;
  findingId: string;
  findingTitle: string;
  cve?: string;
  ruleId?: string;
  originalSeverity: string;
  findingCategory: string;
  algorithmVersion: string;
  profileVersionLabel: string;
  intelSnapshotAt?: string;
  evidenceTimestamp: string;
  assessedAt: string;
  contextualRiskScore?: number;
  lowerBoundScore: number;
  upperBoundScore: number;
  riskClassification: RiskClassification;
  uncertaintyBandSpan?: string;
  evidenceCoveragePercent: number;
  insufficientContext: boolean;
  kevListed: boolean;
  epssProbability?: number;
  assetCriticalityScore?: number;
  missingFactors: string[];
  staleFactors: string[];
  conflictingFactors: string[];
  inapplicableFactors: string[];
  factors: RiskFactorBreakdown[];
  correlations: FindingCorrelationLink[];
  explanation: string;
}

export interface PrioritizedFindingRisk {
  findingId: string;
  projectId: string;
  scanId: string;
  title: string;
  cve?: string;
  ruleId?: string;
  findingCategory: string;
  originalSeverity: string;
  findingStatus: string;
  contextualRiskScore?: number;
  lowerBoundScore: number;
  upperBoundScore: number;
  riskClassification: RiskClassification;
  uncertaintyBandSpan?: string;
  evidenceCoveragePercent: number;
  insufficientContext: boolean;
  kevListed: boolean;
  epssProbability?: number;
  assetCriticalityScore?: number;
  missingFactors: string[];
  explanation: string;
  assessedAt: string;
}

export interface ProjectRiskSummary {
  runId?: string;
  projectId: string;
  scanId?: string;
  profileKey: string;
  profileVersionLabel: string;
  algorithmVersion: string;
  projectRiskIndex: number;
  highestFindingScore: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  minimalCount: number;
  insufficientContextCount: number;
  acceptedExcludedCount: number;
  falsePositiveExcludedCount: number;
  duplicateGroupCount: number;
  averageEvidenceCoverage: number;
  kevListedCount: number;
  assessedAt?: string;
  topPrioritizedFindings: PrioritizedFindingRisk[];
}

export interface RiskEvaluationRun {
  id: string;
  projectId: string;
  scanId: string;
  profileKey: string;
  profileVersionLabel: string;
  algorithmVersion: string;
  triggerType: string;
  status: string;
  triggeredByEmail?: string;
  intelSnapshotAt?: string;
  findingsEvaluated: number;
  insufficientContextCount: number;
  durationMs?: number;
  errorMessage?: string;
  createdAt: string;
  projectRiskIndex?: number;
  highestFindingScore?: number;
}

export interface AssetContext {
  projectId: string;
  environmentTier: string;
  businessCriticality: string;
  dataSensitivity: string;
  serviceImportance: string;
  configured: boolean;
  configuredByEmail?: string;
  configuredAt?: string;
  justification?: string;
}

export interface AssetContextHistory {
  id: string;
  changedByEmail: string;
  previousJson?: string;
  currentJson: string;
  justification?: string;
  changedAt: string;
}

export interface RiskProfileVersion {
  id: string;
  versionNumber: number;
  versionLabel: string;
  algorithmVersion: string;
  weights: Record<string, number>;
  thresholds: Record<string, number>;
  minEvidenceCoverage: number;
  active: boolean;
  immutableBaseline: boolean;
  createdByEmail?: string;
  changeNote?: string;
  createdAt: string;
}

export interface RiskProfile {
  id: string;
  profileKey: string;
  name: string;
  description?: string;
  systemBaseline: boolean;
  activeVersionId?: string;
  activeVersionLabel?: string;
  versions: RiskProfileVersion[];
}

export interface RiskAnalyticsData {
  assessedFindingsCount: number;
  criticalContextualCount: number;
  highContextualCount: number;
  mediumContextualCount: number;
  lowContextualCount: number;
  minimalContextualCount: number;
  insufficientContextCount: number;
  promotedAboveScannerSeverityCount: number;
  demotedBelowScannerSeverityCount: number;
  averageEvidenceCoverage: number;
  projectSummaries: ProjectRiskSummary[];
}

export interface SecurityGraphNodeItem {
  id: string;
  stableKey: string;
  nodeType: string;
  legacyType: GraphNode["type"];
  label: string;
  sourceReference?: string;
  evidenceState: string;
  riskLevel: string;
  findingId?: string;
  assessmentId?: string;
  originalSeverity?: string;
  contextualRiskScore?: number;
  lowerBoundScore?: number;
  upperBoundScore?: number;
  evidenceCoveragePercent?: number;
  profileVersionLabel?: string;
  dcrsAlgorithmVersion?: string;
  assessedAt?: string;
  metadata?: Record<string, unknown>;
}

export interface SecurityGraphEdgeItem {
  id: string;
  source: string;
  target: string;
  relationshipType: string;
  traversable: boolean;
  evidenceReference?: string;
  evidenceCertainty: string;
  evidenceTimestamp: string;
  derivationMethod: string;
  algorithmVersion: string;
  explanation: string;
}

export interface GraphEvidenceItem {
  id: string;
  nodeId?: string;
  edgeId?: string;
  sourceFile?: string;
  lineStart?: number;
  evidenceKind: string;
  certainty: string;
  summary: string;
  recordedAt: string;
}

export interface PotentialSecurityPathStep {
  stepOrder: number;
  nodeId: string;
  nodeLabel: string;
  nodeType: string;
  edgeId?: string;
  relationshipType?: string;
  edgeCertainty?: string;
  stepSummary: string;
}

export interface PotentialSecurityPath {
  id: string;
  snapshotId: string;
  projectId: string;
  scanId: string;
  title: string;
  startNodeId: string;
  targetNodeId: string;
  hopCount: number;
  priorityScore: number;
  priorityTier: string;
  maxUniqueFindingDcrs?: number;
  uniqueFindingCount: number;
  kevFindingCount: number;
  hasExposureEvidence: boolean;
  hasPrivilegeEvidence: boolean;
  assetCriticalityTier?: string;
  relationshipCoveragePercent: number;
  overallCertainty: string;
  missingContext: string[];
  limitationsNote: string;
  explanation: string;
  priorityRationale: string;
  pathAlgorithmVersion: string;
  steps: PotentialSecurityPathStep[];
}

export interface SecurityGraphSnapshotSummary {
  id: string | null;
  runId: string | null;
  projectId: string;
  scanId: string | null;
  riskRunId?: string;
  sourceRevision?: string;
  triggerType: string;
  status: string;
  completenessStatus: string;
  evidenceCoveragePercent: number;
  nodeCount: number;
  edgeCount: number;
  potentialPathCount: number;
  ambiguousEdgeCount: number;
  truncatedTraversal: boolean;
  missingContextSummary: string[];
  failureReason?: string;
  algorithmVersion: string;
  pathAlgorithmVersion: string;
  durationMs?: number;
  generatedAt: string | null;
}

export interface SecurityGraphSnapshotResponse {
  snapshot: SecurityGraphSnapshotSummary;
  nodes: SecurityGraphNodeItem[];
  edges: SecurityGraphEdgeItem[];
  paths: PotentialSecurityPath[];
  nodesTruncated: boolean;
  totalNodesInSnapshot: number;
  totalEdgesInSnapshot: number;
}

export interface GraphNodeDetailResponse {
  node: SecurityGraphNodeItem;
  incomingEdges: SecurityGraphEdgeItem[];
  outgoingEdges: SecurityGraphEdgeItem[];
  evidence: GraphEvidenceItem[];
}

export interface GraphEdgeDetailResponse {
  edge: SecurityGraphEdgeItem;
  sourceNode?: SecurityGraphNodeItem;
  targetNode?: SecurityGraphNodeItem;
  evidence: GraphEvidenceItem[];
}

export interface GraphComparisonResponse {
  baselineSnapshot: SecurityGraphSnapshotSummary;
  targetSnapshot: SecurityGraphSnapshotSummary;
  comparisonWarning: boolean;
  comparisonWarningMessage?: string;
  addedNodesCount: number;
  removedNodesCount: number;
  changedNodesCount: number;
  addedEdgesCount: number;
  removedEdgesCount: number;
  changedEdgesCount: number;
  newPathsCount: number;
  removedPathsCount: number;
  interpretationNote: string;
  nodeChanges: {
    stableKey: string;
    nodeType: string;
    label: string;
    changeType: string;
    previousRiskLevel?: string;
    currentRiskLevel?: string;
    previousDcrs?: number;
    currentDcrs?: number;
  }[];
  edgeChanges: {
    canonicalKey: string;
    relationshipType: string;
    changeType: string;
    previousCertainty?: string;
    currentCertainty?: string;
    explanation: string;
  }[];
  pathChanges: {
    canonicalPathKey: string;
    title: string;
    changeType: string;
    previousPriority?: number;
    currentPriority?: number;
  }[];
}

export interface GraphAnalyticsData {
  projectId?: string;
  latestSnapshotId?: string;
  completenessStatus: string;
  totalSnapshots: number;
  totalNodes: number;
  totalEdges: number;
  potentialPathCount: number;
  highPriorityPathCount: number;
  exposureNodeCount: number;
  vulnerableComponentCount: number;
  privilegedContextCount: number;
  ambiguousRelationshipCount: number;
  averageEvidenceCoverage: number;
  nodeTypeDistribution: Record<string, number>;
  relationshipTypeDistribution: Record<string, number>;
  highestPriorityPath?: PotentialSecurityPath;
  recentSnapshots: SecurityGraphSnapshotSummary[];
}

export interface RemediationEvidenceItem {
  id: string;
  evidenceKind: string;
  sourceFile?: string;
  lineStart?: number;
  certainty: string;
  summary: string;
  createdAt: string;
}

export interface RemediationActionDependency {
  sourceRecommendationId: string;
  targetRecommendationId: string;
  targetTitle: string;
  relationType: string;
  reason: string;
}

export interface RemediationRecommendationSummary {
  id: string;
  projectId: string;
  scanId: string;
  sourceRevision?: string;
  riskRunId?: string;
  graphSnapshotId?: string;
  findingId: string;
  ruleCode: string;
  findingCategory: string;
  actionType: string;
  applicabilityStatus: string;
  title: string;
  description: string;
  correctiveAction: string;
  cveId?: string;
  componentName?: string;
  ecosystem?: string;
  installedVersion?: string;
  fixedVersion?: string;
  fixSource?: string;
  fixAvailable: boolean;
  dependencyDepth?: number;
  dependencyType?: string;
  dependencyPath?: string;
  kevListed: boolean;
  baselineDcrsScore?: number;
  evidenceCoveragePercent: number;
  simulationSupported: boolean;
  manualReviewRequired: boolean;
  effort: "LOW" | "MEDIUM" | "HIGH";
  priorityScore: number;
  priorityRank: number;
  priorityRationale: string;
  algorithmVersion: string;
  affectedFile?: string;
  affectedLine?: number;
  diffAvailable: boolean;
  status: string;
  limitations: string;
  verificationInstructions: string;
  createdAt: string;
}

export interface RemediationRecommendationDetail {
  recommendation: RemediationRecommendationSummary;
  originalConfigSnippet?: string;
  proposedConfigSnippet?: string;
  diffPreview?: string;
  prerequisites: string[];
  compatibilityNotes?: string;
  operationalImpact?: string;
  sideEffects?: string;
  references: string[];
  evidence: RemediationEvidenceItem[];
  dependencies: RemediationActionDependency[];
}

export interface SimulationFindingDelta {
  findingId: string;
  baselineScore?: number;
  projectedScore?: number;
  baselineLower: number;
  baselineUpper: number;
  projectedLower: number;
  projectedUpper: number;
  baselineClassification: string;
  projectedClassification: string;
  changedFactors: string[];
  unchangedFactors: string[];
  unknownFactors: string[];
  explanation: string;
}

export interface RemediationSimulationResult {
  id?: string;
  projectId: string;
  baselineScanId: string;
  baselineRiskRunId?: string;
  baselineGraphSnapshotId?: string;
  name: string;
  simulationAlgorithmVersion: string;
  dcrsAlgorithmVersion: string;
  staleBaseline: boolean;
  status: string;
  baselineRiskIndex?: number;
  projectedRiskIndex?: number;
  deltaRisk?: number;
  relativeReductionPercent?: number;
  baselineLowerBound?: number;
  baselineUpperBound?: number;
  projectedLowerBound?: number;
  projectedUpperBound?: number;
  lowerReduction?: number;
  upperReduction?: number;
  baselineEvidenceCoverage: number;
  projectedEvidenceCoverage: number;
  baselinePathCount: number;
  projectedPathCount: number;
  baselineMaxPathPriority?: number;
  projectedMaxPathPriority?: number;
  graphScopeCompatible: boolean;
  changedRelationships: {
    sourceLabel: string;
    targetLabel: string;
    relationshipType: string;
    changeKind: string;
    detail: string;
  }[];
  conflictsDetected: string[];
  assumptions: string[];
  limitations: string[];
  explanation: string;
  createdByEmail?: string;
  createdAt: string;
  actions: {
    recommendationId: string;
    executionOrder: number;
    actionType: string;
    applied: boolean;
    transformationSummary: string;
  }[];
  findingDeltas: SimulationFindingDelta[];
}

export interface RemediationOptimizationResponse {
  projectId: string;
  baselineScanId: string;
  algorithmName: string;
  maxCandidatesConsidered: number;
  maxSimulationsAllowed: number;
  simulationsExecuted: number;
  durationMs: number;
  truncated: boolean;
  conflictFiltered: boolean;
  baselineRiskIndex?: number;
  projectedRiskIndex?: number;
  totalDeltaRisk?: number;
  relativeReductionPercent?: number;
  totalEffortPoints: number;
  skippedConflictsOrManual: string[];
  selectedSteps: {
    stepOrder: number;
    recommendationId: string;
    title: string;
    actionType: string;
    effort: string;
    cumulativeProjectedRiskIndex: number;
    marginalDeltaRisk: number;
  }[];
  combinedSimulation: RemediationSimulationResult;
  limitationsNote: string;
}

export interface RemediationPlanItem {
  id: string;
  planId: string;
  recommendationId: string;
  title: string;
  actionType: string;
  effort: string;
  displayOrder: number;
  status: string;
  assignedToUserId?: string;
  assignedToEmail?: string;
  notes?: string;
  targetDate?: string;
  manualReviewRequired: boolean;
  affectedFile?: string;
  createdAt: string;
  updatedAt: string;
}

export interface RemediationVerificationRun {
  id: string;
  planId: string;
  baselineScanId: string;
  verificationScanId: string;
  overallOutcome: string;
  scopeCompatible: boolean;
  missingFiles: string[];
  verifiedResolvedCount: number;
  stillPresentCount: number;
  partiallyAddressedCount: number;
  inconclusiveCount: number;
  manualRequiredCount: number;
  baselineRiskIndex?: number;
  verifiedRiskIndex?: number;
  verifiedDeltaRisk?: number;
  projectedDeltaRisk?: number;
  itemOutcomes: {
    recommendationId: string;
    title: string;
    findingId: string;
    actionType: string;
    outcome: string;
    reason: string;
  }[];
  summary: string;
  triggeredByEmail?: string;
  verifiedAt: string;
}

export interface RemediationPlan {
  id: string;
  projectId: string;
  baselineScanId?: string;
  sourceSimulationId?: string;
  title: string;
  notes?: string;
  status: string;
  targetDate?: string;
  createdByEmail?: string;
  createdAt: string;
  updatedAt: string;
  items: RemediationPlanItem[];
  verifications: RemediationVerificationRun[];
}

export interface RemediationStatusHistoryItem {
  id: string;
  planId?: string;
  planItemId?: string;
  recommendationId?: string;
  fromStatus?: string;
  toStatus: string;
  changedByEmail: string;
  note?: string;
  changedAt: string;
}

export interface RemediationAnalyticsData {
  projectId?: string;
  totalActionableRecommendations: number;
  knownFixCount: number;
  manualReviewCount: number;
  openPlanCount: number;
  plannedActionsCount: number;
  verifiedCorrectiveActionsCount: number;
  failedVerificationCount: number;
  deferredActionsCount: number;
  latestProjectedRiskReduction?: number;
  latestVerifiedRiskReduction?: number;
  remainingContextualRisk?: number;
  recentHistory: RemediationStatusHistoryItem[];
}

/* ---------------- Phase 8 Policy Engine & Automated Deployment Gate Types ---------------- */

export interface PolicyRuleRegistryEntry {
  ruleType: string;
  defaultRuleCode: string;
  title: string;
  category: string;
  valueType: "INTEGER" | "DECIMAL" | "BOOLEAN" | "STRING_LIST" | string;
  allowedOperators: string[];
  requiredEvidence: string[];
  defaultSeverity: string;
  defaultMissingEvidenceBehavior: string;
  defaultExceptionEligible: boolean;
  evaluationScope: string;
  complianceNote: string;
  standardsRefs: string[];
}

export interface PolicyRuleSpec {
  ruleCode?: string;
  ruleType: string;
  name?: string;
  category?: string;
  operator: string;
  thresholdValue: unknown;
  requiredEvidence?: string[];
  evaluationScope?: string;
  severity?: string;
  enforcementMode?: "ENFORCE" | "MONITOR" | "ADVISORY" | string;
  missingEvidenceBehavior?: "BLOCK" | "REVIEW_REQUIRED" | "ALLOW_WITH_WARNING" | string;
  exceptionEligible?: boolean;
  explanationTemplate?: string;
  standardsRefs?: string[];
}

export interface SecurityPolicyRule {
  id: string;
  ruleCode: string;
  ruleType: string;
  name: string;
  category: string;
  operator: string;
  thresholdValue: string;
  requiredEvidence: string[];
  evaluationScope: string;
  severity: string;
  enforcementMode: string;
  missingEvidenceBehavior: string;
  exceptionEligible: boolean;
  explanationTemplate: string;
  standardsRefs: string[];
}

export interface SecurityPolicyVersion {
  id: string;
  policyId: string;
  versionNumber: number;
  versionLabel: string;
  status: string;
  changeDescription?: string;
  immutableChecksum: string;
  effectiveFrom?: string;
  createdByEmail: string;
  activatedByEmail?: string;
  activatedAt?: string;
  createdAt: string;
  rules: SecurityPolicyRule[];
}

export interface SecurityPolicyRecord {
  id: string;
  organizationId: string;
  projectId?: string;
  policyKey: string;
  name: string;
  description?: string;
  scope: "ORGANIZATION" | "ENVIRONMENT" | "PROJECT" | string;
  environmentScope: string;
  enforcementMode: "ENFORCE" | "MONITOR" | "ADVISORY" | string;
  status: "DRAFT" | "ACTIVE" | "INACTIVE" | "ARCHIVED" | string;
  mandatory: boolean;
  activeVersionId?: string;
  activeVersionNumber?: number;
  ownerEmail: string;
  createdAt: string;
  updatedAt: string;
  versions: SecurityPolicyVersion[];
}

export interface PolicyTemplateRecord {
  templateKey: string;
  name: string;
  description: string;
  scope: string;
  environmentScope: string;
  enforcementMode: string;
  mandatory: boolean;
  disclaimer: string;
  rules: PolicyRuleSpec[];
}

export interface CreateSecurityPolicyPayload {
  policyKey: string;
  name: string;
  description?: string;
  scope: "ORGANIZATION" | "ENVIRONMENT" | "PROJECT";
  projectId?: string;
  environmentScope: string;
  enforcementMode: "ENFORCE" | "MONITOR" | "ADVISORY";
  mandatory?: boolean;
  changeDescription?: string;
  rules: PolicyRuleSpec[];
}

export interface CreatePolicyVersionPayload {
  changeDescription?: string;
  effectiveFrom?: string;
  rules: PolicyRuleSpec[];
}

export interface EffectivePolicyConflict {
  ruleType: string;
  resolution: string;
  message: string;
}

export interface EffectivePolicySet {
  projectId: string;
  environment: string;
  activePolicyCount: number;
  totalEffectiveRules: number;
  resolvedPolicies: SecurityPolicyRecord[];
  effectiveRules: SecurityPolicyRule[];
  conflictsDetected: EffectivePolicyConflict[];
  precedenceNotes: string[];
}

export interface DeploymentCandidateRecord {
  id: string;
  projectId: string;
  sourceId?: string;
  scanId: string;
  sourceLabel: string;
  sourceChecksum?: string;
  gitCommitSha?: string;
  imageDigest?: string;
  artifactType: string;
  environment: string;
  riskRunId?: string;
  graphSnapshotId?: string;
  createdByEmail: string;
  createdAt: string;
}

export interface PolicyViolationEvidence {
  evidenceKind: string;
  findingId?: string;
  sourceFile?: string;
  lineStart?: number;
  certainty?: string;
  summary: string;
}

export interface EvaluatedPolicyRule {
  id: string;
  policyId: string;
  policyVersionId: string;
  ruleCode: string;
  ruleType: string;
  ruleName: string;
  category: string;
  enforcementMode: string;
  outcome: "SATISFIED" | "VIOLATED" | "UNKNOWN" | "NOT_APPLICABLE" | "EVALUATION_ERROR" | string;
  operator: string;
  observedValue: string;
  requiredValue: string;
  missingEvidence?: string;
  exceptionEligible: boolean;
  exceptionApplied: boolean;
  appliedExceptionId?: string;
  explanation: string;
  standardsRefs: string[];
  evidence: PolicyViolationEvidence[];
}

export interface PolicyEvaluationSummary {
  id: string;
  projectId: string;
  candidateId?: string;
  scanId?: string;
  environment: string;
  engineVersion: string;
  evidenceStatus: string;
  totalRules: number;
  satisfiedCount: number;
  violatedCount: number;
  unknownCount: number;
  notApplicableCount: number;
  errorCount: number;
  advisoryCount: number;
  truncatedEvaluation: boolean;
  evaluationMs: number;
  evaluatedByEmail: string;
  evaluatedAt: string;
  policyVersionIds: string[];
  evidenceSummary: Record<string, unknown>;
  rules: EvaluatedPolicyRule[];
}

export interface DeploymentGateDecision {
  decisionId: string;
  gateEvaluationId: string;
  evaluationRunId: string;
  candidateId: string;
  projectId: string;
  sourceId?: string;
  sourceLabel: string;
  sourceChecksum?: string;
  artifactType: string;
  imageDigest?: string;
  environment: string;
  scanId: string;
  decision: "PASS" | "BLOCK" | "REVIEW_REQUIRED" | string;
  eligible: boolean;
  validityStatus: "VALID" | "STALE" | "INVALIDATED" | string;
  invalidationReason?: string;
  engineVersion: string;
  evidenceStatus: string;
  blockingViolationCount: number;
  reviewRequirementCount: number;
  advisoryCount: number;
  unknownEvidenceCount: number;
  policyVersionReferences: string[];
  appliedExceptionIds: string[];
  recommendedActions: string[];
  explanation: string;
  evaluatedAt: string;
  validUntil: string;
  evaluatedRules: EvaluatedPolicyRule[];
}

export interface PolicySimulationResult {
  id: string;
  projectId: string;
  scanId: string;
  environment: string;
  simulatedDecision: string;
  baselineDecision?: string;
  authoritative: boolean;
  violatedCount: number;
  unknownCount: number;
  satisfiedCount: number;
  limitations: string;
  ruleComparisons: Record<string, unknown>[];
  simulatedByEmail: string;
  simulatedAt: string;
}

export interface PolicyExceptionRecord {
  id: string;
  projectId: string;
  policyId?: string;
  ruleCode: string;
  candidateId?: string;
  findingId?: string;
  scopeLabel: string;
  justification: string;
  compensatingControls?: string;
  supportingEvidence?: string;
  status: string;
  requestedByEmail: string;
  approvedByEmail?: string;
  decisionComment?: string;
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
  currentlyExpired: boolean;
}

export interface PolicyApprovalRecord {
  id: string;
  projectId: string;
  candidateId: string;
  evaluationRunId?: string;
  reason: string;
  status: string;
  requestedByEmail: string;
  reviewerEmail?: string;
  reviewerComment?: string;
  decidedAt?: string;
  expiresAt: string;
  createdAt: string;
}

export interface PolicyAnalyticsData {
  scope: string;
  activePolicies: number;
  activePolicyVersions: number;
  totalEvaluations: number;
  passCount: number;
  blockCount: number;
  reviewRequiredCount: number;
  incompleteEvidenceCount: number;
  activeExceptions: number;
  expiredExceptions: number;
  pendingApprovals: number;
  staleDecisions: number;
  violationsByCategory: Record<string, number>;
  topViolatedRules: Record<string, unknown>[];
  decisionsByEnvironment: Record<string, Record<string, number>>;
}

export type CiProviderType = "GITHUB_ACTIONS" | "GITLAB_CI" | "JENKINS" | "GENERIC_CI";
export type IntegrationStatus = "ACTIVE" | "DISABLED" | "REVOKED";
export type ConnectivityStatus = "NOT_TESTED" | "VERIFIED" | "FAILED" | "UNKNOWN";
export type SourceVerificationStatus = "PENDING" | "VERIFIED_COMMIT" | "UNVERIFIED_ARCHIVE" | "VERIFICATION_FAILED" | "MISMATCH";

export interface CiIntegrationCredential {
  id: string;
  integrationId: string;
  publicCredentialId: string;
  label: string;
  allowedScopes: string[];
  status: "ACTIVE" | "EXPIRED" | "REVOKED" | string;
  expiresAt: string;
  lastUsedAt?: string;
  revokedAt?: string;
  createdByEmail: string;
  createdAt: string;
}

export interface GeneratedCiCredentialResponse {
  credential: CiIntegrationCredential;
  plaintextToken: string;
  securityWarning: string;
}

export interface CiWebhookConfigSummary {
  integrationId: string;
  providerType: CiProviderType;
  secretVersion: number;
  status: string;
  activatedAt: string;
  rotatedAt?: string;
  webhookPath: string;
}

export interface CiWebhookDelivery {
  id: string;
  integrationId: string;
  providerDeliveryId: string;
  eventType: string;
  payloadSha256: string;
  repositoryIdentity?: string;
  gitRef?: string;
  commitSha?: string;
  processingStatus: string;
  sanitizedReason?: string;
  pipelineExecutionId?: string;
  receivedAt: string;
}

export interface CiIntegrationRecord {
  id: string;
  organizationId: string;
  projectId: string;
  projectName: string;
  integrationName: string;
  providerType: CiProviderType;
  canonicalRepoIdentity: string;
  repositoryUrl: string;
  allowedGitRefs: string[];
  allowedEnvironments: string[];
  status: IntegrationStatus;
  connectivityStatus: ConnectivityStatus;
  connectivityNote?: string;
  createdByEmail: string;
  lastInteractionAt?: string;
  createdAt: string;
  updatedAt: string;
  webhookConfig?: CiWebhookConfigSummary;
  credentials: CiIntegrationCredential[];
}

export interface CreateCiIntegrationPayload {
  projectId: string;
  integrationName: string;
  providerType: CiProviderType;
  repositoryUrl: string;
  canonicalRepoIdentity?: string;
  allowedGitRefs?: string[];
  allowedEnvironments?: string[];
}

export interface UpdateCiIntegrationPayload {
  integrationName?: string;
  repositoryUrl?: string;
  canonicalRepoIdentity?: string;
  allowedGitRefs?: string[];
  allowedEnvironments?: string[];
}

export interface PipelineExecutionEvent {
  id: string;
  eventSequence: number;
  eventType: string;
  previousStatus?: string;
  newStatus: string;
  details?: string;
  occurredAt: string;
}

export interface PipelineGateStatus {
  executionId: string;
  integrationId: string;
  projectId: string;
  repository: string;
  gitRef: string;
  commitSha: string;
  sourceId?: string;
  sourceChecksum?: string;
  sourceVerificationStatus: SourceVerificationStatus;
  environment: string;
  executionStatus: string;
  scanId?: string;
  candidateId?: string;
  decisionId?: string;
  decision?: "PASS" | "BLOCK" | "REVIEW_REQUIRED" | string;
  eligible: boolean;
  continuationAllowed: boolean;
  authorizationScope: "SOURCE_STAGE_ONLY" | string;
  validityState: string;
  evaluatedAt?: string;
  validUntil?: string;
  blockingViolationCount: number;
  reviewRequirementCount: number;
  unknownEvidenceCount: number;
  denialReason?: string;
  correlationId?: string;
  recommendedActions: string[];
}

export interface CiPipelineExecution {
  id: string;
  organizationId: string;
  projectId: string;
  projectName: string;
  integrationId: string;
  integrationName: string;
  providerType: CiProviderType;
  triggerType: string;
  providerRunId?: string;
  providerRunAttempt: number;
  repositoryIdentity: string;
  gitRef: string;
  commitSha: string;
  sourceId?: string;
  sourceChecksum?: string;
  sourceVerificationStatus: SourceVerificationStatus;
  environment: string;
  status: string;
  gateDecision?: string;
  continuationAllowed: boolean;
  authorizationScope: "SOURCE_STAGE_ONLY" | string;
  scanId?: string;
  candidateId?: string;
  decisionId?: string;
  sanitizedFailureReason?: string;
  correlationId?: string;
  triggeredBy: string;
  createdAt: string;
  startedAt?: string;
  completedAt?: string;
  durationMs: number;
  gateStatus?: PipelineGateStatus;
  events: PipelineExecutionEvent[];
}

export interface CicdAnalyticsData {
  totalIntegrations: number;
  activeIntegrations: number;
  verifiedIntegrations: number;
  totalExecutions: number;
  runningExecutions: number;
  authorizedContinuations: number;
  blockedExecutions: number;
  reviewRequiredExecutions: number;
  failedExecutions: number;
  cancelledExecutions: number;
  averageDurationMs: number;
  outcomesByDecision: Record<string, number>;
  executionsByEnvironment: Record<string, number>;
  executionsByProvider: Record<string, number>;
}

// Phase 10: Container Artifacts, Cosign Trust Policies, Kubernetes Admission, Schedules & Reports
export interface ArtifactRegistryRecord {
  id: string;
  name: string;
  registryHost: string;
  registryType: string;
  baseUrl: string;
  tlsVerify: boolean;
  allowPrivateNetwork: boolean;
  authMode: string;
  credentialsConfigured: boolean;
  caCertificateConfigured: boolean;
  status: string;
  connectivityStatus: string;
  connectivityMessage?: string;
  lastVerifiedAt?: string;
  createdByEmail: string;
  createdAt: string;
}

export interface ContainerArtifactRecord {
  id: string;
  projectId: string;
  registryId?: string;
  pipelineExecutionId?: string;
  sourceId?: string;
  sourceScanId?: string;
  registryHost: string;
  repositoryName: string;
  requestedTag?: string;
  requestedRef: string;
  manifestDigest?: string;
  manifestMediaType?: string;
  architecture?: string;
  osName?: string;
  multiPlatformIndex: boolean;
  configDigest?: string;
  compressedSizeBytes?: number;
  sourceCommitSha?: string;
  sourceRepoUrl?: string;
  digestVerificationStatus: "PENDING" | "VERIFIED" | "FAILED" | "MISMATCH" | "TAG_ONLY_UNPINNED";
  verificationError?: string;
  immutableReference?: string;
  createdByEmail: string;
  createdAt: string;
  updatedAt: string;
}

export interface ArtifactScanJobRecord {
  id: string;
  artifactId: string;
  status: string;
  scannerVersion?: string;
  trivyDbVersion?: string;
  archiveSha256?: string;
  findingCount: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  secretCount: number;
  misconfigCount: number;
  errorCode?: string;
  errorMessage?: string;
  queuedAt: string;
  startedAt?: string;
  completedAt?: string;
}

export interface ArtifactFindingRecord {
  id: string;
  artifactScanId: string;
  title: string;
  description?: string;
  type: string;
  severity: Severity;
  layerDigest?: string;
  target?: string;
  packageName?: string;
  installedVersion?: string;
  fixedVersion?: string;
  cve?: string;
  purl?: string;
  fixAvailable: boolean;
  kevListed: boolean;
  epssScore?: number;
  cvssScore?: number;
  contextualScore?: number;
  uncertaintyUpper?: number;
  evidenceRedacted?: string;
  rawSource: string;
}

export interface TrustPolicyRecord {
  id: string;
  projectId?: string;
  name: string;
  description?: string;
  signerType: "COSIGN_KEY" | "COSIGN_KEYLESS";
  status: "ACTIVE" | "INACTIVE" | "REVOKED";
  activeVersionId?: string;
  activeVersionNumber: number;
  keyFingerprintSha256?: string;
  oidcIssuer?: string;
  subjectPattern?: string;
  requireRekor: boolean;
  immutableChecksum?: string;
  createdAt: string;
  updatedAt: string;
}

export interface ArtifactSignatureRecord {
  id: string;
  artifactId: string;
  trustPolicyId?: string;
  verificationStatus: "VERIFIED" | "MISSING" | "INVALID_SIGNATURE" | "UNTRUSTED_SIGNER" | "REVOKED" | "ERROR";
  signerType?: string;
  signerIdentity?: string;
  keyFingerprintSha256?: string;
  rekorVerified: boolean;
  verifierVersion?: string;
  diagnosticMessage?: string;
  verifiedAt: string;
}

export interface ArtifactProvenanceRecord {
  id: string;
  artifactId: string;
  trustPolicyId?: string;
  verificationStatus: "VERIFIED" | "MISSING" | "INVALID_ATTESTATION" | "DIGEST_MISMATCH" | "UNTRUSTED_BUILDER" | "SOURCE_MISMATCH" | "ERROR";
  predicateType?: string;
  subjectDigest?: string;
  subjectMatchesArtifact: boolean;
  builderId?: string;
  sourceRepository?: string;
  sourceCommitSha?: string;
  sourceCommitMatches: boolean;
  sourceStageDecision?: string;
  verifierVersion?: string;
  diagnosticMessage?: string;
  verifiedAt: string;
}

export interface ArtifactAuthorizationRecord {
  id: string;
  artifactId: string;
  policyEvaluationId: string;
  manifestDigest?: string;
  immutableReference?: string;
  clusterId?: string;
  namespaceName?: string;
  environment: string;
  authorizationScope: "ARTIFACT_DEPLOYMENT" | string;
  decision: "PASS" | "BLOCK" | "REVIEW_REQUIRED";
  eligible: boolean;
  validityStatus: "VALID" | "STALE" | "INVALIDATED" | "EXPIRED";
  invalidationReason?: string;
  validUntil: string;
  decidedAt: string;
}

export interface ArtifactDetailBundle {
  artifact: ContainerArtifactRecord;
  scans: ArtifactScanJobRecord[];
  latestSignature?: ArtifactSignatureRecord | null;
  latestProvenance?: ArtifactProvenanceRecord | null;
  authorizations: ArtifactAuthorizationRecord[];
  latestRisk?: {
    riskIndex: number;
    maxFindingScore: number;
    maxUncertaintyUpper: number;
    evidenceCoveragePct: number;
    explanation: string;
  } | null;
}

export interface KubernetesClusterRecord {
  id: string;
  name: string;
  clusterIdentifier: string;
  environment: string;
  enforcementMode: "ENFORCE" | "AUDIT";
  protectUnregisteredNamespaces: boolean;
  excludedNamespacesJson: string;
  webhookTokenPrefix: string;
  status: string;
  failPolicy: string;
  lastAdmissionAt?: string;
  createdByEmail: string;
  createdAt: string;
}

export interface ClusterNamespaceBindingRecord {
  id: string;
  clusterId: string;
  projectId: string;
  namespaceName: string;
  environment: string;
  enforcementOverride: "INHERIT" | "ENFORCE" | "AUDIT";
  createdAt: string;
}

export interface KubernetesAdmissionEventRecord {
  id: string;
  clusterId: string;
  projectId?: string;
  artifactId?: string;
  authorizationId?: string;
  admissionUid: string;
  operation: string;
  resourceKind: string;
  namespaceName: string;
  resourceName: string;
  dryRun: boolean;
  allowed: boolean;
  enforcementMode: string;
  decisionOutcome: string;
  latencyMs: number;
  imagesInspectedJson: string;
  denialReasonsJson: string;
  authorizationStatus?: string;
  evaluatedAt: string;
}

export interface ScanScheduleRecord {
  id: string;
  projectId: string;
  targetType: "PROJECT_SOURCE" | "CONTAINER_ARTIFACT";
  artifactId?: string;
  name: string;
  cadence: "DAILY" | "WEEKLY" | "CRON";
  cronExpression?: string;
  environment: string;
  enabled: boolean;
  lastRunAt?: string;
  nextRunAt: string;
  lastRunStatus?: string;
}

export interface ComplianceControlRecord {
  framework: string;
  controlId: string;
  controlTitle: string;
  evidenceStatus: string;
  evidenceSummary: string;
}
