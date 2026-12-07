package com.deployshield.artifact.model;

import com.deployshield.integration.provider.AuthorizationScope;
import com.deployshield.policy.DecisionValidityStatus;
import com.deployshield.policy.GateDecisionType;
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
@Table(name = "artifact_deployment_authorizations")
public class ArtifactDeploymentAuthorizationEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "artifact_id", nullable = false)
    private UUID artifactId;

    @Column(name = "policy_evaluation_id", nullable = false)
    private UUID policyEvaluationId;

    @Column(name = "artifact_scan_id")
    private UUID artifactScanId;

    @Column(name = "signature_verification_id")
    private UUID signatureVerificationId;

    @Column(name = "provenance_verification_id")
    private UUID provenanceVerificationId;

    @Column(name = "manifest_digest", length = 128)
    private String manifestDigest;

    @Column(name = "immutable_reference", length = 600)
    private String immutableReference;

    @Column(name = "cluster_id")
    private UUID clusterId;

    @Column(name = "namespace_name", length = 128)
    private String namespaceName;

    @Column(name = "environment", nullable = false, length = 24)
    private String environment;

    @Enumerated(EnumType.STRING)
    @Column(name = "authorization_scope", nullable = false, length = 32)
    private AuthorizationScope authorizationScope = AuthorizationScope.ARTIFACT_DEPLOYMENT;

    @Enumerated(EnumType.STRING)
    @Column(name = "decision", nullable = false, length = 24)
    private GateDecisionType decision;

    @Column(name = "eligible", nullable = false)
    private boolean eligible;

    @Enumerated(EnumType.STRING)
    @Column(name = "validity_status", nullable = false, length = 24)
    private DecisionValidityStatus validityStatus = DecisionValidityStatus.VALID;

    @Column(name = "invalidation_reason", columnDefinition = "TEXT")
    private String invalidationReason;

    @Column(name = "policy_versions_json", nullable = false, columnDefinition = "TEXT")
    private String policyVersionsJson;

    @Column(name = "trust_policy_version_checksum", length = 64)
    private String trustPolicyVersionChecksum;

    @Column(name = "valid_until", nullable = false)
    private Instant validUntil;

    @Column(name = "decided_at", nullable = false)
    private Instant decidedAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (id == null) id = UUID.randomUUID();
        if (decidedAt == null) decidedAt = now;
        if (createdAt == null) createdAt = now;
        updatedAt = now;
    }

    @PreUpdate
    void onUpdate() { updatedAt = Instant.now(); }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getOrganizationId() { return organizationId; }
    public void setOrganizationId(UUID organizationId) { this.organizationId = organizationId; }
    public UUID getProjectId() { return projectId; }
    public void setProjectId(UUID projectId) { this.projectId = projectId; }
    public UUID getArtifactId() { return artifactId; }
    public void setArtifactId(UUID artifactId) { this.artifactId = artifactId; }
    public UUID getPolicyEvaluationId() { return policyEvaluationId; }
    public void setPolicyEvaluationId(UUID policyEvaluationId) { this.policyEvaluationId = policyEvaluationId; }
    public UUID getArtifactScanId() { return artifactScanId; }
    public void setArtifactScanId(UUID artifactScanId) { this.artifactScanId = artifactScanId; }
    public UUID getSignatureVerificationId() { return signatureVerificationId; }
    public void setSignatureVerificationId(UUID signatureVerificationId) { this.signatureVerificationId = signatureVerificationId; }
    public UUID getProvenanceVerificationId() { return provenanceVerificationId; }
    public void setProvenanceVerificationId(UUID provenanceVerificationId) { this.provenanceVerificationId = provenanceVerificationId; }
    public String getManifestDigest() { return manifestDigest; }
    public void setManifestDigest(String manifestDigest) { this.manifestDigest = manifestDigest; }
    public String getImmutableReference() { return immutableReference; }
    public void setImmutableReference(String immutableReference) { this.immutableReference = immutableReference; }
    public UUID getClusterId() { return clusterId; }
    public void setClusterId(UUID clusterId) { this.clusterId = clusterId; }
    public String getNamespaceName() { return namespaceName; }
    public void setNamespaceName(String namespaceName) { this.namespaceName = namespaceName; }
    public String getEnvironment() { return environment; }
    public void setEnvironment(String environment) { this.environment = environment; }
    public AuthorizationScope getAuthorizationScope() { return authorizationScope; }
    public void setAuthorizationScope(AuthorizationScope authorizationScope) { this.authorizationScope = authorizationScope; }
    public GateDecisionType getDecision() { return decision; }
    public void setDecision(GateDecisionType decision) { this.decision = decision; }
    public boolean isEligible() { return eligible; }
    public void setEligible(boolean eligible) { this.eligible = eligible; }
    public DecisionValidityStatus getValidityStatus() { return validityStatus; }
    public void setValidityStatus(DecisionValidityStatus validityStatus) { this.validityStatus = validityStatus; }
    public String getInvalidationReason() { return invalidationReason; }
    public void setInvalidationReason(String invalidationReason) { this.invalidationReason = invalidationReason; }
    public String getPolicyVersionsJson() { return policyVersionsJson; }
    public void setPolicyVersionsJson(String policyVersionsJson) { this.policyVersionsJson = policyVersionsJson; }
    public String getTrustPolicyVersionChecksum() { return trustPolicyVersionChecksum; }
    public void setTrustPolicyVersionChecksum(String trustPolicyVersionChecksum) { this.trustPolicyVersionChecksum = trustPolicyVersionChecksum; }
    public Instant getValidUntil() { return validUntil; }
    public void setValidUntil(Instant validUntil) { this.validUntil = validUntil; }
    public Instant getDecidedAt() { return decidedAt; }
    public void setDecidedAt(Instant decidedAt) { this.decidedAt = decidedAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public Instant getCreatedAt() { return createdAt; }
}
