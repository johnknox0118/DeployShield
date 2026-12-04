package com.deployshield.risk;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "risk_scoring_profiles")
public class RiskScoringProfileEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id")
    private UUID organizationId;

    @Column(name = "profile_key", nullable = false, length = 64)
    private String profileKey;

    @Column(name = "name", nullable = false, length = 120)
    private String name;

    @Column(name = "description", length = 500)
    private String description;

    @Column(name = "system_baseline", nullable = false)
    private boolean systemBaseline;

    @Column(name = "active_version_id")
    private UUID activeVersionId;

    @Column(name = "created_by_user_id")
    private UUID createdByUserId;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected RiskScoringProfileEntity() {
    }

    public RiskScoringProfileEntity(
            UUID organizationId, String profileKey, String name, String description,
            boolean systemBaseline, UUID createdByUserId
    ) {
        this.organizationId = organizationId;
        this.profileKey = profileKey;
        this.name = name;
        this.description = description;
        this.systemBaseline = systemBaseline;
        this.createdByUserId = createdByUserId;
    }

    @PrePersist
    void prePersist() {
        Instant now = Instant.now();
        if (id == null) id = UUID.randomUUID();
        if (createdAt == null) createdAt = now;
        if (updatedAt == null) updatedAt = now;
    }

    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public String getProfileKey() { return profileKey; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public boolean isSystemBaseline() { return systemBaseline; }
    public UUID getActiveVersionId() { return activeVersionId; }
    public void setActiveVersionId(UUID activeVersionId) {
        this.activeVersionId = activeVersionId;
        this.updatedAt = Instant.now();
    }
    public UUID getCreatedByUserId() { return createdByUserId; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
