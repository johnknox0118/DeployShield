package com.deployshield.remediation;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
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
@Table(name = "remediation_status_history")
public class RemediationStatusHistoryEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Transient
    private boolean isNew = true;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "plan_id")
    private UUID planId;

    @Column(name = "plan_item_id")
    private UUID planItemId;

    @Column(name = "recommendation_id")
    private UUID recommendationId;

    @Column(name = "from_status", length = 32)
    private String fromStatus;

    @Column(name = "to_status", nullable = false, length = 32)
    private String toStatus;

    @Column(name = "changed_by_user_id")
    private UUID changedByUserId;

    @Column(name = "changed_by_email", nullable = false, length = 254)
    private String changedByEmail;

    @Column(name = "note", columnDefinition = "TEXT")
    private String note;

    @Column(name = "changed_at", nullable = false)
    private Instant changedAt;

    protected RemediationStatusHistoryEntity() {
    }

    public RemediationStatusHistoryEntity(
            UUID organizationId, UUID projectId, UUID planId, UUID planItemId, UUID recommendationId,
            String fromStatus, String toStatus, UUID changedByUserId, String changedByEmail, String note, Instant changedAt
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.planId = planId;
        this.planItemId = planItemId;
        this.recommendationId = recommendationId;
        this.fromStatus = fromStatus;
        this.toStatus = toStatus;
        this.changedByUserId = changedByUserId;
        this.changedByEmail = changedByEmail;
        this.note = note;
        this.changedAt = changedAt != null ? changedAt : Instant.now();
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (changedAt == null) changedAt = Instant.now(); }
    @PostPersist @PostLoad void markNotNew() { this.isNew = false; }

    @Override public UUID getId() { return id; }
    @Override public boolean isNew() { return isNew || id == null; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getPlanId() { return planId; }
    public UUID getPlanItemId() { return planItemId; }
    public UUID getRecommendationId() { return recommendationId; }
    public String getFromStatus() { return fromStatus; }
    public String getToStatus() { return toStatus; }
    public UUID getChangedByUserId() { return changedByUserId; }
    public String getChangedByEmail() { return changedByEmail; }
    public String getNote() { return note; }
    public Instant getChangedAt() { return changedAt; }
}
