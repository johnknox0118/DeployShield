package com.deployshield.graph;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "graph_generation_runs")
public class GraphGenerationRunEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "scan_id", nullable = false)
    private UUID scanId;

    @Column(name = "risk_run_id")
    private UUID riskRunId;

    @Column(name = "trigger_type", nullable = false, length = 32)
    private String triggerType;

    @Column(name = "status", nullable = false, length = 24)
    private String status;

    @Column(name = "triggered_by_email", length = 254)
    private String triggeredByEmail;

    @Column(name = "algorithm_version", nullable = false, length = 32)
    private String algorithmVersion;

    @Column(name = "duration_ms")
    private Long durationMs;

    @Column(name = "error_message", length = 300)
    private String errorMessage;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected GraphGenerationRunEntity() {
    }

    public GraphGenerationRunEntity(
            UUID organizationId,
            UUID projectId,
            UUID scanId,
            UUID riskRunId,
            String triggerType,
            String status,
            String triggeredByEmail,
            String algorithmVersion
    ) {
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.scanId = scanId;
        this.riskRunId = riskRunId;
        this.triggerType = triggerType;
        this.status = status;
        this.triggeredByEmail = triggeredByEmail;
        this.algorithmVersion = algorithmVersion;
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
    public UUID getRiskRunId() { return riskRunId; }
    public void setRiskRunId(UUID riskRunId) { this.riskRunId = riskRunId; }
    public String getTriggerType() { return triggerType; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getTriggeredByEmail() { return triggeredByEmail; }
    public String getAlgorithmVersion() { return algorithmVersion; }
    public Long getDurationMs() { return durationMs; }
    public void setDurationMs(Long durationMs) { this.durationMs = durationMs; }
    public String getErrorMessage() { return errorMessage; }
    public void setErrorMessage(String errorMessage) { this.errorMessage = errorMessage; }
    public Instant getCreatedAt() { return createdAt; }
}
