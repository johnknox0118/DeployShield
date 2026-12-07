import type * as T from "@/types";

export interface AuthApi { login(email: string, password: string): Promise<T.AuthUser>; register(name: string, email: string, password: string): Promise<T.AuthUser>; me(): Promise<T.AuthUser | null>; demoLogin(role: T.Role): Promise<T.AuthUser>; logout(): Promise<void> }
export interface ProjectsApi {
  list(): Promise<T.Project[]>;
  get(id: string): Promise<T.Project | undefined>;
  create(p: { name: string; description?: string; environment: T.Environment; repoType: T.Project["repoType"]; technology: string }): Promise<T.Project>;
  update(id: string, patch: { name?: string; description?: string; environment?: T.Environment; technology?: string; status?: T.Project["status"] }): Promise<T.Project>;
  remove(id: string): Promise<void>;
  sources(projectId: string): Promise<T.ProjectSource[]>;
  source(projectId: string, sourceId: string): Promise<T.ProjectSource>;
  sourceFiles(projectId: string, sourceId: string, category?: T.SourceFileCategory): Promise<T.SourceFileItem[]>;
  deleteSource(projectId: string, sourceId: string): Promise<void>;
  /** POST /projects/{id}/uploads (multipart/form-data, field "file") */ uploadZip(projectId: string, file: File): Promise<T.ProjectSourceResponse>;
  /** POST /projects/{id}/repository (JSON { repositoryUrl }) */ connectRepository(projectId: string, repositoryUrl: string): Promise<T.ProjectSourceResponse>;
}
export interface HealthApi { /** GET /health */ check(): Promise<T.HealthResponse> }
export interface ScansApi {
  list(): Promise<T.ScanSummary[]>;
  get(id: string): Promise<T.ScanSummary | undefined>;
  start(req: T.ScanRequest): Promise<{ scanId: string }>;
  cancel(id: string): Promise<void>;
  events(id: string, onEvent: (e: T.ScanEvent) => void): { close(): void; label: string };
  compare?(projectId: string, baselineScanId: string, targetScanId: string): Promise<T.ScanComparisonData>;
  health(): Promise<T.ScannerHealthItem[]>;
}
export interface FindingsApi {
  list(): Promise<T.Finding[]>;
  get(id: string): Promise<T.Finding | undefined>;
  update(id: string, patch: Partial<Pick<T.Finding, "status">>): Promise<T.Finding>;
  intelligence?(id: string): Promise<T.FindingIntelligence>;
  risk?(id: string): Promise<T.FindingRiskAssessment>;
  history?(id: string): Promise<T.FindingReviewHistoryItem[]>;
  review?(id: string, req: T.FindingReviewRequest): Promise<T.Finding>;
}
export interface SbomApi {
  get(projectId: string): Promise<T.Sbom>;
  artifacts?(projectId: string): Promise<T.SbomArtifactSummary[]>;
  downloadArtifact?(projectId: string, artifactId: string): Promise<{ blob: Blob; filename: string }>;
  components?(projectId: string, params?: { search?: string; ecosystem?: string; version?: string; vulnerableOnly?: boolean; license?: string; dependencyType?: string; page?: number; size?: number }): Promise<{ items: T.SbomComponent[]; totalCount: number }>;
  componentDetail?(projectId: string, componentId: string): Promise<T.SbomComponentDetail>;
  dependencyGraph?(projectId: string, params?: { onlyVulnerable?: boolean; search?: string; maxNodes?: number }): Promise<T.DependencyGraphData>;
  licenses?(projectId: string, license?: string): Promise<T.LicenseInventoryData>;
}
export interface RiskApi {
  get(projectId: string): Promise<T.RiskFactors[]>;
  summary?(projectId: string): Promise<T.ProjectRiskSummary>;
  prioritized?(projectId: string, params?: { classification?: string; kevOnly?: boolean; unknownContextOnly?: boolean; category?: string; minCoverage?: number; sortBy?: string; page?: number; size?: number }): Promise<T.PrioritizedFindingRisk[]>;
  assessmentRuns?(projectId: string): Promise<T.RiskEvaluationRun[]>;
  reassess?(projectId: string, profileVersionId?: string): Promise<T.ProjectRiskSummary>;
  assetContext?(projectId: string): Promise<T.AssetContext>;
  updateAssetContext?(projectId: string, req: { environmentTier: string; businessCriticality: string; dataSensitivity: string; serviceImportance: string; justification?: string }): Promise<T.AssetContext>;
  assetContextHistory?(projectId: string): Promise<T.AssetContextHistory[]>;
  profiles?(): Promise<T.RiskProfile[]>;
  analytics?(): Promise<T.RiskAnalyticsData>;
  graph(projectId: string): Promise<T.SecurityGraph>;
  dashboard(): Promise<T.DashboardData>;
  history(projectId: string): Promise<T.VersionEntry[]>;
}
export interface AnalyticsApi {
  get(params?: { projectId?: string; scanId?: string }): Promise<T.SupplyChainAnalyticsData>;
}
export interface IntelligenceApi {
  providers(): Promise<T.IntelligenceHealthItem[]>;
}
export interface SecurityGraphApi {
  getLatest(projectId: string, maxNodes?: number): Promise<T.SecurityGraphSnapshotResponse>;
  getByScan(scanId: string, maxNodes?: number): Promise<T.SecurityGraphSnapshotResponse>;
  listSnapshots(projectId: string): Promise<T.SecurityGraphSnapshotSummary[]>;
  getSnapshot(graphId: string, maxNodes?: number): Promise<T.SecurityGraphSnapshotResponse>;
  getNode(graphId: string, nodeId: string): Promise<T.GraphNodeDetailResponse>;
  getEdge(graphId: string, edgeId: string): Promise<T.GraphEdgeDetailResponse>;
  listPaths(graphId: string, params?: { minTier?: string; page?: number; size?: number }): Promise<T.PotentialSecurityPath[]>;
  getPath(graphId: string, pathId: string): Promise<T.PotentialSecurityPath>;
  compare(projectId: string, baselineGraphId: string, targetGraphId: string): Promise<T.GraphComparisonResponse>;
  projectAnalytics(projectId: string): Promise<T.GraphAnalyticsData>;
  orgAnalytics(): Promise<T.GraphAnalyticsData>;
  regenerate(projectId: string): Promise<T.SecurityGraphSnapshotResponse>;
}
export interface RemediationApi {
  list(projectId: string): Promise<T.RemediationAction[]>;
  recommendations?(projectId: string): Promise<T.RemediationRecommendationSummary[]>;
  generate?(projectId: string): Promise<T.RemediationRecommendationSummary[]>;
  forFinding?(findingId: string): Promise<T.RemediationRecommendationSummary[]>;
  detail?(recommendationId: string): Promise<T.RemediationRecommendationDetail>;
  simulate?(projectId: string, req: { name?: string; baselineScanId?: string; recommendationIds: string[] }): Promise<T.RemediationSimulationResult>;
  simulations?(projectId: string): Promise<T.RemediationSimulationResult[]>;
  simulation?(simulationId: string): Promise<T.RemediationSimulationResult>;
  optimize?(projectId: string, req?: { maxActions?: number; maxEffortPoints?: number; quickWinsOnly?: boolean }): Promise<T.RemediationOptimizationResponse>;
  createPlan?(projectId: string, req: { title: string; notes?: string; sourceSimulationId?: string; targetDate?: string; recommendationIds: string[] }): Promise<T.RemediationPlan>;
  plans?(projectId: string): Promise<T.RemediationPlan[]>;
  plan?(planId: string): Promise<T.RemediationPlan>;
  addPlanItem?(planId: string, req: { recommendationId: string; notes?: string }): Promise<T.RemediationPlan>;
  updatePlanItem?(planId: string, itemId: string, req: { status?: string; displayOrder?: number; notes?: string }): Promise<T.RemediationPlan>;
  archivePlan?(planId: string): Promise<T.RemediationPlan>;
  verifyPlan?(planId: string, verificationScanId?: string): Promise<T.RemediationVerificationRun>;
  history?(projectId: string): Promise<T.RemediationStatusHistoryItem[]>;
  analytics?(projectId: string): Promise<T.RemediationAnalyticsData>;
  orgAnalytics?(): Promise<T.RemediationAnalyticsData>;
}
export interface PoliciesApi {
  list(): Promise<T.Policy[]>;
  save(p: T.Policy): Promise<T.Policy>;
  evaluate(projectId: string, env: T.Environment): Promise<T.GateEvaluation>;
  ruleRegistry?(): Promise<T.PolicyRuleRegistryEntry[]>;
  templates?(): Promise<T.PolicyTemplateRecord[]>;
  listSecurityPolicies?(): Promise<T.SecurityPolicyRecord[]>;
  getSecurityPolicy?(policyId: string): Promise<T.SecurityPolicyRecord>;
  createSecurityPolicy?(req: T.CreateSecurityPolicyPayload): Promise<T.SecurityPolicyRecord>;
  deactivateSecurityPolicy?(policyId: string): Promise<T.SecurityPolicyRecord>;
  archiveSecurityPolicy?(policyId: string): Promise<T.SecurityPolicyRecord>;
  createDraftVersion?(policyId: string, req: T.CreatePolicyVersionPayload): Promise<T.SecurityPolicyVersion>;
  updateDraftVersion?(policyId: string, versionId: string, req: T.CreatePolicyVersionPayload): Promise<T.SecurityPolicyVersion>;
  activatePolicy?(policyId: string, versionId?: string): Promise<T.SecurityPolicyRecord>;
  restoreVersionAsDraft?(policyId: string, versionId: string): Promise<T.SecurityPolicyVersion>;
  compareVersions?(policyId: string, baselineVersionId: string, targetVersionId: string): Promise<Record<string, unknown>>;
  effectivePolicies?(projectId: string, environment: string): Promise<T.EffectivePolicySet>;
  evaluateProject?(projectId: string, req?: { environment?: string; scanId?: string; maxScanAgeHours?: number }): Promise<T.PolicyEvaluationSummary>;
  evaluations?(projectId: string): Promise<T.PolicyEvaluationSummary[]>;
  simulate?(projectId: string, req: { scanId?: string; environment?: string; policyId?: string; draftVersionId?: string; baselineVersionId?: string; adHocRules?: T.PolicyRuleSpec[] }): Promise<T.PolicySimulationResult>;
  candidates?(projectId: string): Promise<T.DeploymentCandidateRecord[]>;
  createCandidate?(projectId: string, req?: { scanId?: string; environment?: string; gitCommitSha?: string; imageDigest?: string }): Promise<T.DeploymentCandidateRecord>;
  evaluateCandidate?(candidateId: string, req?: { maxScanAgeHours?: number }): Promise<T.DeploymentGateDecision>;
  candidateEligibility?(candidateId: string): Promise<T.DeploymentGateDecision>;
  evaluateProjectGate?(projectId: string, req?: { environment?: string; scanId?: string; gitCommitSha?: string; imageDigest?: string; maxScanAgeHours?: number }): Promise<T.DeploymentGateDecision>;
  decisions?(projectId: string): Promise<T.DeploymentGateDecision[]>;
  exceptions?(projectId?: string): Promise<T.PolicyExceptionRecord[]>;
  requestException?(req: { projectId: string; policyId?: string; ruleCode: string; candidateId?: string; findingId?: string; scopeLabel?: string; justification: string; compensatingControls?: string; supportingEvidence?: string; durationDays?: number }): Promise<T.PolicyExceptionRecord>;
  approveException?(exceptionId: string, comment?: string): Promise<T.PolicyExceptionRecord>;
  rejectException?(exceptionId: string, comment?: string): Promise<T.PolicyExceptionRecord>;
  revokeException?(exceptionId: string, comment?: string): Promise<T.PolicyExceptionRecord>;
  reviews?(projectId?: string): Promise<T.PolicyApprovalRecord[]>;
  requestReview?(req: { projectId?: string; candidateId: string; evaluationRunId?: string; reason: string; durationHours?: number }): Promise<T.PolicyApprovalRecord>;
  approveReview?(reviewId: string, comment?: string): Promise<T.PolicyApprovalRecord>;
  rejectReview?(reviewId: string, comment?: string): Promise<T.PolicyApprovalRecord>;
  revokeReview?(reviewId: string): Promise<T.PolicyApprovalRecord>;
  analytics?(projectId: string): Promise<T.PolicyAnalyticsData>;
  orgAnalytics?(): Promise<T.PolicyAnalyticsData>;
}
export interface ReportsApi {
  list(): Promise<T.ReportItem[]>;
  create(r: Omit<T.ReportItem, "id" | "createdAt"> & { reportType?: string; artifactId?: string; title?: string }): Promise<T.ReportItem>;
  download?(reportId: string): Promise<{ blob: Blob; filename: string }>;
  complianceControls?(): Promise<T.ComplianceControlRecord[]>;
}
export interface ArtifactsApi {
  listAll(): Promise<T.ContainerArtifactRecord[]>;
  listProject(projectId: string): Promise<T.ContainerArtifactRecord[]>;
  register(projectId: string, req: { imageReference: string; registryId?: string; sourceScanId?: string; sourceCommitSha?: string; sourceRepoUrl?: string }): Promise<T.ContainerArtifactRecord>;
  detail(artifactId: string): Promise<T.ArtifactDetailBundle>;
  triggerScan(artifactId: string): Promise<T.ArtifactScanJobRecord>;
  findings(artifactId: string): Promise<T.ArtifactFindingRecord[]>;
  sbom(artifactId: string): Promise<{ componentCount: number; specVersion: string; sha256Digest: string; componentsSummaryJson: string; sourceDiffJson?: string }>;
  downloadSbom(artifactId: string): Promise<{ blob: Blob; filename: string }>;
  verifySignature(artifactId: string, trustPolicyId?: string): Promise<T.ArtifactSignatureRecord>;
  verifyProvenance(artifactId: string, trustPolicyId?: string): Promise<T.ArtifactProvenanceRecord>;
  evaluateGate(artifactId: string, req: { environment: string; clusterId?: string; namespaceName?: string }): Promise<T.ArtifactAuthorizationRecord>;
  listRegistries(): Promise<T.ArtifactRegistryRecord[]>;
  createRegistry(req: { name: string; baseUrl: string; registryType: string; authMode?: string; username?: string; secret?: string; tlsVerify?: boolean; allowPrivateNetwork?: boolean; caCertificatePem?: string }): Promise<T.ArtifactRegistryRecord>;
  testRegistry(registryId: string): Promise<T.ArtifactRegistryRecord>;
  deleteRegistry(registryId: string): Promise<void>;
  listTrustPolicies(): Promise<T.TrustPolicyRecord[]>;
  createTrustPolicy(req: { name: string; projectId?: string; description?: string; signerType: "COSIGN_KEY" | "COSIGN_KEYLESS"; publicKeyPem?: string; oidcIssuer?: string; subjectPattern?: string; allowedBuilderIds?: string[]; requireRekor?: boolean }): Promise<T.TrustPolicyRecord>;
  revokeTrustPolicy(trustPolicyId: string): Promise<T.TrustPolicyRecord>;
}
export interface KubernetesApi {
  listClusters(): Promise<T.KubernetesClusterRecord[]>;
  registerCluster(req: { name: string; clusterIdentifier: string; environment: string; enforcementMode?: "ENFORCE" | "AUDIT"; protectUnregisteredNamespaces?: boolean; failPolicy?: string }): Promise<{ cluster: T.KubernetesClusterRecord; webhookBearerToken: string }>;
  rotateToken(clusterId: string): Promise<{ cluster: T.KubernetesClusterRecord; webhookBearerToken: string }>;
  updateMode(clusterId: string, req: { enforcementMode: "ENFORCE" | "AUDIT"; failPolicy?: string; status?: string }): Promise<T.KubernetesClusterRecord>;
  listBindings(clusterId: string): Promise<T.ClusterNamespaceBindingRecord[]>;
  upsertBinding(clusterId: string, req: { projectId: string; namespaceName: string; environment: string; enforcementOverride?: "INHERIT" | "ENFORCE" | "AUDIT" }): Promise<T.ClusterNamespaceBindingRecord>;
  webhookManifest(clusterId: string, webhookUrl?: string, caBundle?: string): Promise<{ yaml: string }>;
  listAdmissions(clusterId?: string): Promise<T.KubernetesAdmissionEventRecord[]>;
}
export interface SchedulesApi {
  list(): Promise<T.ScanScheduleRecord[]>;
  create(req: { projectId: string; targetType: "PROJECT_SOURCE" | "CONTAINER_ARTIFACT"; artifactId?: string; name: string; cadence: "DAILY" | "WEEKLY" | "CRON"; cronExpression?: string; environment: string }): Promise<T.ScanScheduleRecord>;
  toggle(scheduleId: string, enabled: boolean): Promise<T.ScanScheduleRecord>;
  runNow(scheduleId: string): Promise<T.ScanScheduleRecord>;
  reassessments(): Promise<{ id: string; triggerReason: string; artifactsEvaluated: number; authorizationsInvalidated: number; summary: string; executedAt: string }[]>;
  triggerReassessment(projectId?: string): Promise<unknown>;
}
export interface NotificationsApi { list(): Promise<T.NotificationItem[]>; markRead(id: string): Promise<void>; markAllRead?(): Promise<{ markedRead: number }> }
export interface CicdApi {
  listIntegrations(projectId?: string): Promise<T.CiIntegrationRecord[]>;
  getIntegration(integrationId: string): Promise<T.CiIntegrationRecord>;
  createIntegration(req: T.CreateCiIntegrationPayload): Promise<T.CiIntegrationRecord>;
  updateIntegration(integrationId: string, req: T.UpdateCiIntegrationPayload): Promise<T.CiIntegrationRecord>;
  enableIntegration(integrationId: string): Promise<T.CiIntegrationRecord>;
  disableIntegration(integrationId: string): Promise<T.CiIntegrationRecord>;
  deleteIntegration(integrationId: string): Promise<void>;
  listCredentials(integrationId: string): Promise<T.CiIntegrationCredential[]>;
  createCredential(integrationId: string, req: { label?: string; scopes?: string[]; expiresInDays?: number }): Promise<T.GeneratedCiCredentialResponse>;
  rotateCredential(integrationId: string, credentialId: string): Promise<T.GeneratedCiCredentialResponse>;
  revokeCredential(integrationId: string, credentialId: string): Promise<T.CiIntegrationCredential>;
  configureWebhookSecret(integrationId: string, secret: string): Promise<T.CiWebhookConfigSummary>;
  listWebhookDeliveries(integrationId: string): Promise<T.CiWebhookDelivery[]>;
  listExecutions(projectId?: string): Promise<T.CiPipelineExecution[]>;
  getExecution(executionId: string): Promise<T.CiPipelineExecution>;
  cancelExecution(executionId: string): Promise<T.CiPipelineExecution>;
  analytics(): Promise<T.CicdAnalyticsData>;
}
export interface AdminApi {
  users(): Promise<T.AdminUser[]>;
  updateUserRole(userId: string, role: T.Role): Promise<T.AdminUser>;
  updateUserStatus(userId: string, active: boolean): Promise<T.AdminUser>;
  audit(filters?: { action?: string; result?: string; actor?: string }): Promise<T.AuditEvent[]>;
  scannerHealth(): Promise<T.ScannerHealthItem[]>;
  updateScannerDb?(): Promise<T.ScannerHealthItem[]>;
  intelligenceHealth?(): Promise<T.IntelligenceHealthItem[]>;
  intelligenceHistory?(): Promise<T.IntelligenceSyncHistoryItem[]>;
  syncIntelligence?(provider?: string): Promise<T.IntelligenceHealthItem[]>;
  createRiskProfile?(req: { profileKey: string; name: string; description?: string; weights: Record<string, number>; thresholds: Record<string, number>; minEvidenceCoverage: number; changeNote?: string }): Promise<T.RiskProfile>;
  activateRiskProfile?(profileId: string): Promise<T.RiskProfile>;
}

export interface DeployShieldApi {
  mode: "demo" | "backend";
  health: HealthApi; auth: AuthApi; projects: ProjectsApi; scans: ScansApi; findings: FindingsApi; sbom: SbomApi; risk: RiskApi;
  analytics?: AnalyticsApi; intelligence?: IntelligenceApi; securityGraph?: SecurityGraphApi;
  remediation: RemediationApi; policies: PoliciesApi; reports: ReportsApi; notifications: NotificationsApi; admin: AdminApi; cicd?: CicdApi;
  artifacts?: ArtifactsApi; kubernetes?: KubernetesApi; schedules?: SchedulesApi;
}
