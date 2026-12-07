package com.deployshield.integration;

import com.deployshield.integration.provider.AuthorizationScope;
import com.deployshield.integration.provider.CiProviderType;
import com.deployshield.integration.provider.PipelineExecutionStatus;
import com.deployshield.integration.provider.PipelineTriggerType;
import com.deployshield.integration.provider.SourceVerificationStatus;
import com.deployshield.policy.GateDecisionType;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "ci_pipeline_executions")
public class CiPipelineExecutionEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "integration_id", nullable = false)
    private UUID integrationId;

    @Column(name = "credential_id")
    private UUID credentialId;

    @Enumerated(EnumType.STRING)
    @Column(name = "trigger_type", nullable = false, length = 24)
    private PipelineTriggerType triggerType;

    @Enumerated(EnumType.STRING)
    @Column(name = "provider_type", nullable = false, length = 24)
    private CiProviderType providerType;

    @Column(name = "provider_run_id", length = 128)
    private String providerRunId;

    @Column(name = "provider_run_attempt", nullable = false)
    private int providerRunAttempt = 1;

    @Column(name = "idempotency_key", length = 128)
    private String idempotencyKey;

    @Column(name = "repository_identity", nullable = false, length = 255)
    private String repositoryIdentity;

    @Column(name = "git_ref", nullable = false, length = 255)
    private String gitRef;

    @Column(name = "commit_sha", nullable = false, length = 64)
    private String commitSha;

    @Column(name = "source_id")
    private UUID sourceId;

    @Column(name = "source_checksum", length = 64)
    private String sourceChecksum;

    @Enumerated(EnumType.STRING)
    @Column(name = "source_verification_status", nullable = false, length = 32)
    private SourceVerificationStatus sourceVerificationStatus;

    @Column(name = "environment", nullable = false, length = 24)
    private String environment;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 32)
    private PipelineExecutionStatus status;

    @Column(name = "cancel_requested", nullable = false)
    private boolean cancelRequested;

    @Column(name = "scan_id")
    private UUID scanId;

    @Column(name = "candidate_id")
    private UUID candidateId;

    @Column(name = "decision_id")
    private UUID decisionId;

    @Enumerated(EnumType.STRING)
    @Column(name = "gate_decision", length = 24)
    private GateDecisionType gateDecision;

    @Column(name = "continuation_allowed", nullable = false)
    private boolean continuationAllowed;

    @Enumerated(EnumType.STRING)
    @Column(name = "authorization_scope", nullable = false, length = 32)
    private AuthorizationScope authorizationScope = AuthorizationScope.SOURCE_STAGE_ONLY;

    @Column(name = "sanitized_failure_reason", length = 400)
    private String sanitizedFailureReason;

    @Column(name = "correlation_id", length = 64)
    private String correlationId;

    @Column(name = "triggered_by", nullable = false, length = 254)
    private String triggeredBy;

    @Version
    @Column(name = "version_lock", nullable = false)
    private long versionLock;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "started_at")
    private Instant startedAt;

    @Column(name = "completed_at")
    private Instant completedAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected CiPipelineExecutionEntity() {}

    public CiPipelineExecutionEntity(
            UUID organizationId, UUID projectId, UUID integrationId, UUID credentialId,
            PipelineTriggerType triggerType, CiProviderType providerType,
            String providerRunId, int providerRunAttempt, String idempotencyKey,
            String repositoryIdentity, String gitRef, String commitSha, String environment,
            String correlationId, String triggeredBy, Instant now
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.integrationId = integrationId;
        this.credentialId = credentialId;
        this.triggerType = triggerType;
        this.providerType = providerType;
        this.providerRunId = providerRunId;
        this.providerRunAttempt = Math.max(1, providerRunAttempt);
        this.idempotencyKey = idempotencyKey;
        this.repositoryIdentity = repositoryIdentity;
        this.gitRef = gitRef;
        this.commitSha = commitSha;
        this.sourceVerificationStatus = SourceVerificationStatus.PENDING;
        this.environment = environment;
        this.status = PipelineExecutionStatus.RECEIVED;
        this.continuationAllowed = false;
        this.authorizationScope = AuthorizationScope.SOURCE_STAGE_ONLY;
        this.correlationId = correlationId;
        this.triggeredBy = triggeredBy;
        this.createdAt = now != null ? now : Instant.now();
        this.updatedAt = this.createdAt;
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
        if (createdAt == null) createdAt = Instant.now();
        if (updatedAt == null) updatedAt = createdAt;
    }

    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getIntegrationId() { return integrationId; }
    public UUID getCredentialId() { return credentialId; }
    public PipelineTriggerType getTriggerType() { return triggerType; }
    public CiProviderType getProviderType() { return providerType; }
    public String getProviderRunId() { return providerRunId; }
    public int getProviderRunAttempt() { return providerRunAttempt; }
    public String getIdempotencyKey() { return idempotencyKey; }
    public String getRepositoryIdentity() { return repositoryIdentity; }
    public String getGitRef() { return gitRef; }
    public String getCommitSha() { return commitSha; }
    public UUID getSourceId() { return sourceId; }
    public void setSourceId(UUID sourceId) { this.sourceId = sourceId; }
    public String getSourceChecksum() { return sourceChecksum; }
    public void setSourceChecksum(String sourceChecksum) { this.sourceChecksum = sourceChecksum; }
    public SourceVerificationStatus getSourceVerificationStatus() { return sourceVerificationStatus; }
    public void setSourceVerificationStatus(SourceVerificationStatus s) { this.sourceVerificationStatus = s; }
    public String getEnvironment() { return environment; }
    public PipelineExecutionStatus getStatus() { return status; }
    public void setStatus(PipelineExecutionStatus status) { this.status = status; }
    public boolean isCancelRequested() { return cancelRequested; }
    public void setCancelRequested(boolean cancelRequested) { this.cancelRequested = cancelRequested; }
    public UUID getScanId() { return scanId; }
    public void setScanId(UUID scanId) { this.scanId = scanId; }
    public UUID getCandidateId() { return candidateId; }
    public void setCandidateId(UUID candidateId) { this.candidateId = candidateId; }
    public UUID getDecisionId() { return decisionId; }
    public void setDecisionId(UUID decisionId) { this.decisionId = decisionId; }
    public GateDecisionType getGateDecision() { return gateDecision; }
    public void setGateDecision(GateDecisionType gateDecision) { this.gateDecision = gateDecision; }
    public boolean isContinuationAllowed() { return continuationAllowed; }
    public void setContinuationAllowed(boolean continuationAllowed) { this.continuationAllowed = continuationAllowed; }
    public AuthorizationScope getAuthorizationScope() { return authorizationScope; }
    public String getSanitizedFailureReason() { return sanitizedFailureReason; }
    public void setSanitizedFailureReason(String r) { this.sanitizedFailureReason = r; }
    public String getCorrelationId() { return correlationId; }
    public String getTriggeredBy() { return triggeredBy; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getStartedAt() { return startedAt; }
    public void setStartedAt(Instant startedAt) { this.startedAt = startedAt; }
    public Instant getCompletedAt() { return completedAt; }
    public void setCompletedAt(Instant completedAt) { this.completedAt = completedAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
