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
@Table(name = "remediation_action_dependencies")
public class RemediationActionDependencyEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Transient
    private boolean isNew = true;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "scan_id", nullable = false)
    private UUID scanId;

    @Column(name = "source_recommendation_id", nullable = false)
    private UUID sourceRecommendationId;

    @Column(name = "target_recommendation_id", nullable = false)
    private UUID targetRecommendationId;

    @Enumerated(EnumType.STRING)
    @Column(name = "relation_type", nullable = false, length = 32)
    private RemediationDependencyType relationType;

    @Column(name = "reason", nullable = false, columnDefinition = "TEXT")
    private String reason;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected RemediationActionDependencyEntity() {
    }

    public RemediationActionDependencyEntity(
            UUID organizationId, UUID projectId, UUID scanId, UUID sourceRecommendationId,
            UUID targetRecommendationId, RemediationDependencyType relationType, String reason, Instant createdAt
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.scanId = scanId;
        this.sourceRecommendationId = sourceRecommendationId;
        this.targetRecommendationId = targetRecommendationId;
        this.relationType = relationType;
        this.reason = reason;
        this.createdAt = createdAt != null ? createdAt : Instant.now();
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (createdAt == null) createdAt = Instant.now(); }
    @PostPersist @PostLoad void markNotNew() { this.isNew = false; }

    @Override public UUID getId() { return id; }
    @Override public boolean isNew() { return isNew || id == null; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getScanId() { return scanId; }
    public UUID getSourceRecommendationId() { return sourceRecommendationId; }
    public UUID getTargetRecommendationId() { return targetRecommendationId; }
    public RemediationDependencyType getRelationType() { return relationType; }
    public String getReason() { return reason; }
    public Instant getCreatedAt() { return createdAt; }
}
