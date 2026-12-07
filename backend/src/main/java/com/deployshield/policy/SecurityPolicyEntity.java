package com.deployshield.policy;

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
@Table(name = "security_policies")
public class SecurityPolicyEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id")
    private UUID projectId;

    @Column(name = "policy_key", nullable = false, length = 80)
    private String policyKey;

    @Column(name = "name", nullable = false, length = 160)
    private String name;

    @Column(name = "description", columnDefinition = "TEXT")
    private String description;

    @Enumerated(EnumType.STRING)
    @Column(name = "scope", nullable = false, length = 24)
    private PolicyScope scope;

    @Column(name = "environment_scope", nullable = false, length = 24)
    private String environmentScope = "ALL";

    @Enumerated(EnumType.STRING)
    @Column(name = "enforcement_mode", nullable = false, length = 16)
    private PolicyEnforcementMode enforcementMode = PolicyEnforcementMode.ENFORCE;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 20)
    private PolicyStatus status = PolicyStatus.DRAFT;

    @Column(name = "mandatory", nullable = false)
    private boolean mandatory = true;

    @Column(name = "active_version_id")
    private UUID activeVersionId;

    @Column(name = "owner_user_id")
    private UUID ownerUserId;

    @Column(name = "owner_email", length = 254)
    private String ownerEmail;

    @Version
    @Column(name = "version_lock", nullable = false)
    private long versionLock;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected SecurityPolicyEntity() {}

    public SecurityPolicyEntity(
            UUID organizationId, UUID projectId, String policyKey, String name, String description,
            PolicyScope scope, String environmentScope, PolicyEnforcementMode enforcementMode,
            PolicyStatus status, boolean mandatory, UUID ownerUserId, String ownerEmail, Instant now
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.policyKey = policyKey;
        this.name = name;
        this.description = description;
        this.scope = scope;
        this.environmentScope = environmentScope != null ? environmentScope : "ALL";
        this.enforcementMode = enforcementMode != null ? enforcementMode : PolicyEnforcementMode.ENFORCE;
        this.status = status != null ? status : PolicyStatus.DRAFT;
        this.mandatory = mandatory;
        this.ownerUserId = ownerUserId;
        this.ownerEmail = ownerEmail;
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
    public void setProjectId(UUID projectId) { this.projectId = projectId; }
    public String getPolicyKey() { return policyKey; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public PolicyScope getScope() { return scope; }
    public void setScope(PolicyScope scope) { this.scope = scope; }
    public String getEnvironmentScope() { return environmentScope; }
    public void setEnvironmentScope(String environmentScope) { this.environmentScope = environmentScope; }
    public PolicyEnforcementMode getEnforcementMode() { return enforcementMode; }
    public void setEnforcementMode(PolicyEnforcementMode enforcementMode) { this.enforcementMode = enforcementMode; }
    public PolicyStatus getStatus() { return status; }
    public void setStatus(PolicyStatus status) { this.status = status; }
    public boolean isMandatory() { return mandatory; }
    public void setMandatory(boolean mandatory) { this.mandatory = mandatory; }
    public UUID getActiveVersionId() { return activeVersionId; }
    public void setActiveVersionId(UUID activeVersionId) { this.activeVersionId = activeVersionId; }
    public UUID getOwnerUserId() { return ownerUserId; }
    public String getOwnerEmail() { return ownerEmail; }
    public long getVersionLock() { return versionLock; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
