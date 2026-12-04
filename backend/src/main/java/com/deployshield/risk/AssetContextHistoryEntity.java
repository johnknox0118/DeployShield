package com.deployshield.risk;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "asset_context_history")
public class AssetContextHistoryEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "changed_by_user_id")
    private UUID changedByUserId;

    @Column(name = "changed_by_email", nullable = false, length = 254)
    private String changedByEmail;

    @Column(name = "previous_json", columnDefinition = "TEXT")
    private String previousJson;

    @Column(name = "current_json", nullable = false, columnDefinition = "TEXT")
    private String currentJson;

    @Column(name = "justification", length = 500)
    private String justification;

    @Column(name = "changed_at", nullable = false)
    private Instant changedAt;

    protected AssetContextHistoryEntity() {
    }

    public AssetContextHistoryEntity(
            UUID organizationId, UUID projectId, UUID changedByUserId, String changedByEmail,
            String previousJson, String currentJson, String justification, Instant changedAt
    ) {
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.changedByUserId = changedByUserId;
        this.changedByEmail = changedByEmail;
        this.previousJson = previousJson;
        this.currentJson = currentJson;
        this.justification = justification;
        this.changedAt = changedAt != null ? changedAt : Instant.now();
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
        if (changedAt == null) changedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public String getChangedByEmail() { return changedByEmail; }
    public String getPreviousJson() { return previousJson; }
    public String getCurrentJson() { return currentJson; }
    public String getJustification() { return justification; }
    public Instant getChangedAt() { return changedAt; }
}
