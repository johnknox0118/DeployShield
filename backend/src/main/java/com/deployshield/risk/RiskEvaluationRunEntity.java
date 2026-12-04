package com.deployshield.risk;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "risk_evaluation_runs")
public class RiskEvaluationRunEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "scan_id", nullable = false)
    private UUID scanId;

    @Column(name = "profile_id", nullable = false)
    private UUID profileId;

    @Column(name = "profile_version_id", nullable = false)
    private UUID profileVersionId;

    @Column(name = "profile_key", nullable = false, length = 64)
    private String profileKey;

    @Column(name = "profile_version_label", nullable = false, length = 40)
    private String profileVersionLabel;

    @Column(name = "algorithm_version", nullable = false, length = 32)
    private String algorithmVersion;

    @Column(name = "trigger_type", nullable = false, length = 32)
    private String triggerType;

    @Column(name = "status", nullable = false, length = 24)
    private String status;

    @Column(name = "triggered_by_email", length = 254)
    private String triggeredByEmail;

    @Column(name = "intel_snapshot_at")
    private Instant intelSnapshotAt;

    @Column(name = "findings_evaluated", nullable = false)
    private int findingsEvaluated;

    @Column(name = "insufficient_context_count", nullable = false)
    private int insufficientContextCount;

    @Column(name = "duration_ms")
    private Long durationMs;

    @Column(name = "error_message", length = 300)
    private String errorMessage;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected RiskEvaluationRunEntity() {
    }

    public RiskEvaluationRunEntity(
            UUID organizationId, UUID projectId, UUID scanId, UUID profileId, UUID profileVersionId,
            String profileKey, String profileVersionLabel, String algorithmVersion,
            String triggerType, String status, String triggeredByEmail, Instant intelSnapshotAt
    ) {
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.scanId = scanId;
        this.profileId = profileId;
        this.profileVersionId = profileVersionId;
        this.profileKey = profileKey;
        this.profileVersionLabel = profileVersionLabel;
        this.algorithmVersion = algorithmVersion;
        this.triggerType = triggerType;
        this.status = status;
        this.triggeredByEmail = triggeredByEmail;
        this.intelSnapshotAt = intelSnapshotAt;
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
        if (createdAt == null) createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getScanId() { return scanId; }
    public UUID getProfileId() { return profileId; }
    public UUID getProfileVersionId() { return profileVersionId; }
    public String getProfileKey() { return profileKey; }
    public String getProfileVersionLabel() { return profileVersionLabel; }
    public String getAlgorithmVersion() { return algorithmVersion; }
    public String getTriggerType() { return triggerType; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getTriggeredByEmail() { return triggeredByEmail; }
    public Instant getIntelSnapshotAt() { return intelSnapshotAt; }
    public int getFindingsEvaluated() { return findingsEvaluated; }
    public void setFindingsEvaluated(int findingsEvaluated) { this.findingsEvaluated = findingsEvaluated; }
    public int getInsufficientContextCount() { return insufficientContextCount; }
    public void setInsufficientContextCount(int insufficientContextCount) { this.insufficientContextCount = insufficientContextCount; }
    public Long getDurationMs() { return durationMs; }
    public void setDurationMs(Long durationMs) { this.durationMs = durationMs; }
    public String getErrorMessage() { return errorMessage; }
    public void setErrorMessage(String errorMessage) { this.errorMessage = errorMessage; }
    public Instant getCreatedAt() { return createdAt; }
}
