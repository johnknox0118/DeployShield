package com.deployshield.integration;

import com.deployshield.integration.provider.CiProviderType;
import com.deployshield.integration.provider.ConnectivityStatus;
import com.deployshield.integration.provider.IntegrationStatus;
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
@Table(name = "ci_integrations")
public class CiIntegrationEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "integration_name", nullable = false, length = 120)
    private String integrationName;

    @Enumerated(EnumType.STRING)
    @Column(name = "provider_type", nullable = false, length = 24)
    private CiProviderType providerType;

    @Column(name = "canonical_repo_identity", nullable = false, length = 255)
    private String canonicalRepoIdentity;

    @Column(name = "repository_url", nullable = false, length = 500)
    private String repositoryUrl;

    @Column(name = "allowed_git_refs_json", nullable = false, columnDefinition = "TEXT")
    private String allowedGitRefsJson;

    @Column(name = "allowed_environments_json", nullable = false, columnDefinition = "TEXT")
    private String allowedEnvironmentsJson;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 24)
    private IntegrationStatus status;

    @Enumerated(EnumType.STRING)
    @Column(name = "connectivity_status", nullable = false, length = 24)
    private ConnectivityStatus connectivityStatus;

    @Column(name = "connectivity_note", length = 300)
    private String connectivityNote;

    @Column(name = "created_by_user_id")
    private UUID createdByUserId;

    @Column(name = "created_by_email", nullable = false, length = 254)
    private String createdByEmail;

    @Column(name = "last_interaction_at")
    private Instant lastInteractionAt;

    @Version
    @Column(name = "version_lock", nullable = false)
    private long versionLock;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected CiIntegrationEntity() {}

    public CiIntegrationEntity(
            UUID organizationId, UUID projectId, String integrationName, CiProviderType providerType,
            String canonicalRepoIdentity, String repositoryUrl, String allowedGitRefsJson,
            String allowedEnvironmentsJson, UUID createdByUserId, String createdByEmail, Instant now
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.integrationName = integrationName;
        this.providerType = providerType;
        this.canonicalRepoIdentity = canonicalRepoIdentity;
        this.repositoryUrl = repositoryUrl;
        this.allowedGitRefsJson = allowedGitRefsJson;
        this.allowedEnvironmentsJson = allowedEnvironmentsJson;
        this.status = IntegrationStatus.ACTIVE;
        this.connectivityStatus = ConnectivityStatus.NOT_TESTED;
        this.connectivityNote = "Configured; awaiting live credential or pipeline interaction.";
        this.createdByUserId = createdByUserId;
        this.createdByEmail = createdByEmail;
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
    public String getIntegrationName() { return integrationName; }
    public void setIntegrationName(String integrationName) { this.integrationName = integrationName; }
    public CiProviderType getProviderType() { return providerType; }
    public String getCanonicalRepoIdentity() { return canonicalRepoIdentity; }
    public void setCanonicalRepoIdentity(String canonicalRepoIdentity) { this.canonicalRepoIdentity = canonicalRepoIdentity; }
    public String getRepositoryUrl() { return repositoryUrl; }
    public void setRepositoryUrl(String repositoryUrl) { this.repositoryUrl = repositoryUrl; }
    public String getAllowedGitRefsJson() { return allowedGitRefsJson; }
    public void setAllowedGitRefsJson(String allowedGitRefsJson) { this.allowedGitRefsJson = allowedGitRefsJson; }
    public String getAllowedEnvironmentsJson() { return allowedEnvironmentsJson; }
    public void setAllowedEnvironmentsJson(String allowedEnvironmentsJson) { this.allowedEnvironmentsJson = allowedEnvironmentsJson; }
    public IntegrationStatus getStatus() { return status; }
    public void setStatus(IntegrationStatus status) { this.status = status; }
    public ConnectivityStatus getConnectivityStatus() { return connectivityStatus; }
    public void setConnectivityStatus(ConnectivityStatus connectivityStatus) { this.connectivityStatus = connectivityStatus; }
    public String getConnectivityNote() { return connectivityNote; }
    public void setConnectivityNote(String connectivityNote) { this.connectivityNote = connectivityNote; }
    public UUID getCreatedByUserId() { return createdByUserId; }
    public String getCreatedByEmail() { return createdByEmail; }
    public Instant getLastInteractionAt() { return lastInteractionAt; }
    public void setLastInteractionAt(Instant lastInteractionAt) { this.lastInteractionAt = lastInteractionAt; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
