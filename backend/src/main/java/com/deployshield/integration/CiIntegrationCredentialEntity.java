package com.deployshield.integration;

import com.deployshield.integration.provider.CredentialStatus;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "ci_integration_credentials")
public class CiIntegrationCredentialEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "integration_id", nullable = false)
    private UUID integrationId;

    @Column(name = "public_credential_id", nullable = false, unique = true, length = 64)
    private String publicCredentialId;

    @Column(name = "label", nullable = false, length = 120)
    private String label;

    @Column(name = "token_hash", nullable = false, unique = true, length = 128)
    private String tokenHash;

    @Column(name = "allowed_scopes_json", nullable = false, columnDefinition = "TEXT")
    private String allowedScopesJson;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 24)
    private CredentialStatus status;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "last_used_at")
    private Instant lastUsedAt;

    @Column(name = "revoked_at")
    private Instant revokedAt;

    @Column(name = "revoked_by_email", length = 254)
    private String revokedByEmail;

    @Column(name = "created_by_email", nullable = false, length = 254)
    private String createdByEmail;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected CiIntegrationCredentialEntity() {}

    public CiIntegrationCredentialEntity(
            UUID organizationId, UUID integrationId, String publicCredentialId, String label,
            String tokenHash, String allowedScopesJson, Instant expiresAt, String createdByEmail, Instant now
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.integrationId = integrationId;
        this.publicCredentialId = publicCredentialId;
        this.label = label;
        this.tokenHash = tokenHash;
        this.allowedScopesJson = allowedScopesJson;
        this.status = CredentialStatus.ACTIVE;
        this.expiresAt = expiresAt;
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
    public UUID getIntegrationId() { return integrationId; }
    public String getPublicCredentialId() { return publicCredentialId; }
    public String getLabel() { return label; }
    public String getTokenHash() { return tokenHash; }
    public String getAllowedScopesJson() { return allowedScopesJson; }
    public CredentialStatus getStatus() { return status; }
    public void setStatus(CredentialStatus status) { this.status = status; }
    public Instant getExpiresAt() { return expiresAt; }
    public Instant getLastUsedAt() { return lastUsedAt; }
    public void setLastUsedAt(Instant lastUsedAt) { this.lastUsedAt = lastUsedAt; }
    public Instant getRevokedAt() { return revokedAt; }
    public void setRevokedAt(Instant revokedAt) { this.revokedAt = revokedAt; }
    public String getRevokedByEmail() { return revokedByEmail; }
    public void setRevokedByEmail(String revokedByEmail) { this.revokedByEmail = revokedByEmail; }
    public String getCreatedByEmail() { return createdByEmail; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
