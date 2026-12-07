package com.deployshield.artifact.model;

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
@Table(name = "artifact_signature_verifications")
public class ArtifactSignatureVerificationEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "artifact_id", nullable = false)
    private UUID artifactId;

    @Column(name = "trust_policy_id")
    private UUID trustPolicyId;

    @Column(name = "trust_policy_version_id")
    private UUID trustPolicyVersionId;

    @Enumerated(EnumType.STRING)
    @Column(name = "verification_status", nullable = false, length = 32)
    private SignatureVerificationStatus verificationStatus;

    @Enumerated(EnumType.STRING)
    @Column(name = "signer_type", length = 24)
    private SignerType signerType;

    @Column(name = "signer_identity", length = 300)
    private String signerIdentity;

    @Column(name = "key_fingerprint_sha256", length = 64)
    private String keyFingerprintSha256;

    @Column(name = "signature_digest", length = 128)
    private String signatureDigest;

    @Column(name = "rekor_verified", nullable = false)
    private boolean rekorVerified = false;

    @Column(name = "verifier_version", length = 80)
    private String verifierVersion;

    @Column(name = "diagnostic_message", length = 400)
    private String diagnosticMessage;

    @Column(name = "raw_evidence_json", columnDefinition = "TEXT")
    private String rawEvidenceJson;

    @Column(name = "verified_at", nullable = false)
    private Instant verifiedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (id == null) id = UUID.randomUUID();
        if (verifiedAt == null) verifiedAt = now;
        if (createdAt == null) createdAt = now;
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getOrganizationId() { return organizationId; }
    public void setOrganizationId(UUID organizationId) { this.organizationId = organizationId; }
    public UUID getProjectId() { return projectId; }
    public void setProjectId(UUID projectId) { this.projectId = projectId; }
    public UUID getArtifactId() { return artifactId; }
    public void setArtifactId(UUID artifactId) { this.artifactId = artifactId; }
    public UUID getTrustPolicyId() { return trustPolicyId; }
    public void setTrustPolicyId(UUID trustPolicyId) { this.trustPolicyId = trustPolicyId; }
    public UUID getTrustPolicyVersionId() { return trustPolicyVersionId; }
    public void setTrustPolicyVersionId(UUID trustPolicyVersionId) { this.trustPolicyVersionId = trustPolicyVersionId; }
    public SignatureVerificationStatus getVerificationStatus() { return verificationStatus; }
    public void setVerificationStatus(SignatureVerificationStatus verificationStatus) { this.verificationStatus = verificationStatus; }
    public SignerType getSignerType() { return signerType; }
    public void setSignerType(SignerType signerType) { this.signerType = signerType; }
    public String getSignerIdentity() { return signerIdentity; }
    public void setSignerIdentity(String signerIdentity) { this.signerIdentity = signerIdentity; }
    public String getKeyFingerprintSha256() { return keyFingerprintSha256; }
    public void setKeyFingerprintSha256(String keyFingerprintSha256) { this.keyFingerprintSha256 = keyFingerprintSha256; }
    public String getSignatureDigest() { return signatureDigest; }
    public void setSignatureDigest(String signatureDigest) { this.signatureDigest = signatureDigest; }
    public boolean isRekorVerified() { return rekorVerified; }
    public void setRekorVerified(boolean rekorVerified) { this.rekorVerified = rekorVerified; }
    public String getVerifierVersion() { return verifierVersion; }
    public void setVerifierVersion(String verifierVersion) { this.verifierVersion = verifierVersion; }
    public String getDiagnosticMessage() { return diagnosticMessage; }
    public void setDiagnosticMessage(String diagnosticMessage) { this.diagnosticMessage = diagnosticMessage; }
    public String getRawEvidenceJson() { return rawEvidenceJson; }
    public void setRawEvidenceJson(String rawEvidenceJson) { this.rawEvidenceJson = rawEvidenceJson; }
    public Instant getVerifiedAt() { return verifiedAt; }
    public void setVerifiedAt(Instant verifiedAt) { this.verifiedAt = verifiedAt; }
    public Instant getCreatedAt() { return createdAt; }
}
