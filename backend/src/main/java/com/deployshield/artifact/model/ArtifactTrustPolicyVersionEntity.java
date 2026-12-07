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
@Table(name = "artifact_trust_policy_versions")
public class ArtifactTrustPolicyVersionEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "trust_policy_id", nullable = false)
    private UUID trustPolicyId;

    @Column(name = "version_number", nullable = false)
    private int versionNumber;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 24)
    private TrustPolicyStatus status = TrustPolicyStatus.ACTIVE;

    @Column(name = "public_key_pem", columnDefinition = "TEXT")
    private String publicKeyPem;

    @Column(name = "key_fingerprint_sha256", length = 64)
    private String keyFingerprintSha256;

    @Column(name = "oidc_issuer", length = 300)
    private String oidcIssuer;

    @Column(name = "subject_pattern", length = 300)
    private String subjectPattern;

    @Column(name = "allowed_builder_ids_json", columnDefinition = "TEXT")
    private String allowedBuilderIdsJson;

    @Column(name = "require_rekor", nullable = false)
    private boolean requireRekor = false;

    @Column(name = "immutable_checksum", nullable = false, length = 64)
    private String immutableChecksum;

    @Column(name = "activated_by_email", length = 254)
    private String activatedByEmail;

    @Column(name = "activated_at")
    private Instant activatedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (id == null) id = UUID.randomUUID();
        if (createdAt == null) createdAt = now;
        updatedAt = now;
    }

    @PreUpdate
    void onUpdate() { updatedAt = Instant.now(); }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getOrganizationId() { return organizationId; }
    public void setOrganizationId(UUID organizationId) { this.organizationId = organizationId; }
    public UUID getTrustPolicyId() { return trustPolicyId; }
    public void setTrustPolicyId(UUID trustPolicyId) { this.trustPolicyId = trustPolicyId; }
    public int getVersionNumber() { return versionNumber; }
    public void setVersionNumber(int versionNumber) { this.versionNumber = versionNumber; }
    public TrustPolicyStatus getStatus() { return status; }
    public void setStatus(TrustPolicyStatus status) { this.status = status; }
    public String getPublicKeyPem() { return publicKeyPem; }
    public void setPublicKeyPem(String publicKeyPem) { this.publicKeyPem = publicKeyPem; }
    public String getKeyFingerprintSha256() { return keyFingerprintSha256; }
    public void setKeyFingerprintSha256(String keyFingerprintSha256) { this.keyFingerprintSha256 = keyFingerprintSha256; }
    public String getOidcIssuer() { return oidcIssuer; }
    public void setOidcIssuer(String oidcIssuer) { this.oidcIssuer = oidcIssuer; }
    public String getSubjectPattern() { return subjectPattern; }
    public void setSubjectPattern(String subjectPattern) { this.subjectPattern = subjectPattern; }
    public String getAllowedBuilderIdsJson() { return allowedBuilderIdsJson; }
    public void setAllowedBuilderIdsJson(String allowedBuilderIdsJson) { this.allowedBuilderIdsJson = allowedBuilderIdsJson; }
    public boolean isRequireRekor() { return requireRekor; }
    public void setRequireRekor(boolean requireRekor) { this.requireRekor = requireRekor; }
    public String getImmutableChecksum() { return immutableChecksum; }
    public void setImmutableChecksum(String immutableChecksum) { this.immutableChecksum = immutableChecksum; }
    public String getActivatedByEmail() { return activatedByEmail; }
    public void setActivatedByEmail(String activatedByEmail) { this.activatedByEmail = activatedByEmail; }
    public Instant getActivatedAt() { return activatedAt; }
    public void setActivatedAt(Instant activatedAt) { this.activatedAt = activatedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
