package com.deployshield.remediation;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PostLoad;
import jakarta.persistence.PostPersist;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import java.time.Instant;
import java.util.UUID;
import org.springframework.data.domain.Persistable;

@Entity
@Table(name = "remediation_action_items")
public class RemediationActionItemEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Transient
    private boolean isNew = true;

    @Column(name = "recommendation_id", nullable = false)
    private UUID recommendationId;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Enumerated(EnumType.STRING)
    @Column(name = "action_type", nullable = false, length = 48)
    private RemediationActionType actionType;

    @Column(name = "target_key", nullable = false, length = 255)
    private String targetKey;

    @Column(name = "target_kind", nullable = false, length = 64)
    private String targetKind;

    @Column(name = "preconditions_json", columnDefinition = "TEXT")
    private String preconditionsJson;

    @Column(name = "expected_state_change", nullable = false, columnDefinition = "TEXT")
    private String expectedStateChange;

    @Enumerated(EnumType.STRING)
    @Column(name = "effort", nullable = false, length = 16)
    private RemediationEffort effort;

    @Column(name = "operational_impact", nullable = false, columnDefinition = "TEXT")
    private String operationalImpact;

    @Column(name = "verification_requirement", nullable = false, columnDefinition = "TEXT")
    private String verificationRequirement;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected RemediationActionItemEntity() {
    }

    public RemediationActionItemEntity(
            UUID recommendationId, UUID organizationId, UUID projectId, RemediationActionType actionType,
            String targetKey, String targetKind, String preconditionsJson, String expectedStateChange,
            RemediationEffort effort, String operationalImpact, String verificationRequirement, Instant createdAt
    ) {
        this.id = UUID.randomUUID();
        this.recommendationId = recommendationId;
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.actionType = actionType;
        this.targetKey = targetKey;
        this.targetKind = targetKind;
        this.preconditionsJson = preconditionsJson;
        this.expectedStateChange = expectedStateChange;
        this.effort = effort;
        this.operationalImpact = operationalImpact;
        this.verificationRequirement = verificationRequirement;
        this.createdAt = createdAt != null ? createdAt : Instant.now();
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (createdAt == null) createdAt = Instant.now(); }
    @PostPersist @PostLoad void markNotNew() { this.isNew = false; }

    @Override public UUID getId() { return id; }
    @Override public boolean isNew() { return isNew || id == null; }
    public UUID getRecommendationId() { return recommendationId; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public RemediationActionType getActionType() { return actionType; }
    public String getTargetKey() { return targetKey; }
    public String getTargetKind() { return targetKind; }
    public String getPreconditionsJson() { return preconditionsJson; }
    public String getExpectedStateChange() { return expectedStateChange; }
    public RemediationEffort getEffort() { return effort; }
    public String getOperationalImpact() { return operationalImpact; }
    public String getVerificationRequirement() { return verificationRequirement; }
    public Instant getCreatedAt() { return createdAt; }
}
