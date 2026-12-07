package com.deployshield.artifact.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "artifact_registries")
public class ArtifactRegistryEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "name", nullable = false, length = 120)
    private String name;

    @Column(name = "registry_host", nullable = false, length = 255)
    private String registryHost;

    @Enumerated(EnumType.STRING)
    @Column(name = "registry_type", nullable = false, length = 24)
    private RegistryType registryType = RegistryType.OCI_V2;

    @Column(name = "base_url", nullable = false, length = 500)
    private String baseUrl;

    @Column(name = "tls_verify", nullable = false)
    private boolean tlsVerify = true;

    @Column(name = "allow_private_network", nullable = false)
    private boolean allowPrivateNetwork = false;

    @Column(name = "ca_certificate_pem", columnDefinition = "TEXT")
    private String caCertificatePem;

    @Enumerated(EnumType.STRING)
    @Column(name = "auth_mode", nullable = false, length = 24)
    private RegistryAuthMode authMode = RegistryAuthMode.ANONYMOUS;

    @Column(name = "encrypted_username", columnDefinition = "TEXT")
    private String encryptedUsername;

    @Column(name = "encrypted_secret", columnDefinition = "TEXT")
    private String encryptedSecret;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 24)
    private RegistryStatus status = RegistryStatus.ACTIVE;

    @Enumerated(EnumType.STRING)
    @Column(name = "connectivity_status", nullable = false, length = 24)
    private RegistryConnectivityStatus connectivityStatus = RegistryConnectivityStatus.NOT_TESTED;

    @Column(name = "connectivity_message", length = 300)
    private String connectivityMessage;

    @Column(name = "last_verified_at")
    private Instant lastVerifiedAt;

    @Column(name = "created_by_email", nullable = false, length = 254)
    private String createdByEmail;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (id == null) {
            id = UUID.randomUUID();
        }
        if (createdAt == null) {
            createdAt = now;
        }
        updatedAt = now;
    }

    @PreUpdate
    void onUpdate() {
        updatedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getOrganizationId() { return organizationId; }
    public void setOrganizationId(UUID organizationId) { this.organizationId = organizationId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getRegistryHost() { return registryHost; }
    public void setRegistryHost(String registryHost) { this.registryHost = registryHost; }
    public RegistryType getRegistryType() { return registryType; }
    public void setRegistryType(RegistryType registryType) { this.registryType = registryType; }
    public String getBaseUrl() { return baseUrl; }
    public void setBaseUrl(String baseUrl) { this.baseUrl = baseUrl; }
    public boolean isTlsVerify() { return tlsVerify; }
    public void setTlsVerify(boolean tlsVerify) { this.tlsVerify = tlsVerify; }
    public boolean isAllowPrivateNetwork() { return allowPrivateNetwork; }
    public void setAllowPrivateNetwork(boolean allowPrivateNetwork) { this.allowPrivateNetwork = allowPrivateNetwork; }
    public String getCaCertificatePem() { return caCertificatePem; }
    public void setCaCertificatePem(String caCertificatePem) { this.caCertificatePem = caCertificatePem; }
    public RegistryAuthMode getAuthMode() { return authMode; }
    public void setAuthMode(RegistryAuthMode authMode) { this.authMode = authMode; }
    public String getEncryptedUsername() { return encryptedUsername; }
    public void setEncryptedUsername(String encryptedUsername) { this.encryptedUsername = encryptedUsername; }
    public String getEncryptedSecret() { return encryptedSecret; }
    public void setEncryptedSecret(String encryptedSecret) { this.encryptedSecret = encryptedSecret; }
    public RegistryStatus getStatus() { return status; }
    public void setStatus(RegistryStatus status) { this.status = status; }
    public RegistryConnectivityStatus getConnectivityStatus() { return connectivityStatus; }
    public void setConnectivityStatus(RegistryConnectivityStatus connectivityStatus) { this.connectivityStatus = connectivityStatus; }
    public String getConnectivityMessage() { return connectivityMessage; }
    public void setConnectivityMessage(String connectivityMessage) { this.connectivityMessage = connectivityMessage; }
    public Instant getLastVerifiedAt() { return lastVerifiedAt; }
    public void setLastVerifiedAt(Instant lastVerifiedAt) { this.lastVerifiedAt = lastVerifiedAt; }
    public String getCreatedByEmail() { return createdByEmail; }
    public void setCreatedByEmail(String createdByEmail) { this.createdByEmail = createdByEmail; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
