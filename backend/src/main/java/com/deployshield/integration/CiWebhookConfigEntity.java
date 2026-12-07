package com.deployshield.integration;

import com.deployshield.integration.provider.CiProviderType;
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
@Table(name = "ci_webhook_configs")
public class CiWebhookConfigEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "integration_id", nullable = false, unique = true)
    private UUID integrationId;

    @Enumerated(EnumType.STRING)
    @Column(name = "provider_type", nullable = false, length = 24)
    private CiProviderType providerType;

    @Column(name = "encrypted_secret", nullable = false, columnDefinition = "TEXT")
    private String encryptedSecret;

    @Column(name = "secret_version", nullable = false)
    private int secretVersion;

    @Column(name = "status", nullable = false, length = 24)
    private String status;

    @Column(name = "activated_at", nullable = false)
    private Instant activatedAt;

    @Column(name = "rotated_at")
    private Instant rotatedAt;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected CiWebhookConfigEntity() {}

    public CiWebhookConfigEntity(
            UUID organizationId, UUID integrationId, CiProviderType providerType,
            String encryptedSecret, int secretVersion, Instant now
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.integrationId = integrationId;
        this.providerType = providerType;
        this.encryptedSecret = encryptedSecret;
        this.secretVersion = secretVersion;
        this.status = "ACTIVE";
        this.activatedAt = now != null ? now : Instant.now();
        this.createdAt = this.activatedAt;
        this.updatedAt = this.activatedAt;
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
    public CiProviderType getProviderType() { return providerType; }
    public String getEncryptedSecret() { return encryptedSecret; }
    public void setEncryptedSecret(String encryptedSecret) { this.encryptedSecret = encryptedSecret; }
    public int getSecretVersion() { return secretVersion; }
    public void setSecretVersion(int secretVersion) { this.secretVersion = secretVersion; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public Instant getActivatedAt() { return activatedAt; }
    public Instant getRotatedAt() { return rotatedAt; }
    public void setRotatedAt(Instant rotatedAt) { this.rotatedAt = rotatedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
