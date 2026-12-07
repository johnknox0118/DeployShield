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
@Table(name = "artifact_provenance_verifications")
public class ArtifactProvenanceVerificationEntity {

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
    private ProvenanceVerificationStatus verificationStatus;

    @Column(name = "predicate_type", length = 240)
    private String predicateType;

    @Column(name = "subject_digest", length = 128)
    private String subjectDigest;

    @Column(name = "subject_matches_artifact", nullable = false)
    private boolean subjectMatchesArtifact = false;

    @Column(name = "builder_id", length = 300)
    private String builderId;

    @Column(name = "source_repository", length = 500)
    private String sourceRepository;

    @Column(name = "source_commit_sha", length = 64)
    private String sourceCommitSha;

    @Column(name = "source_commit_matches", nullable = false)
    private boolean sourceCommitMatches = false;

    @Column(name = "source_stage_decision", length = 24)
    private String sourceStageDecision;

    @Column(name = "verifier_version", length = 80)
    private String verifierVersion;

    @Column(name = "diagnostic_message", length = 400)
    private String diagnosticMessage;

    @Column(name = "raw_predicate_json", columnDefinition = "TEXT")
    private String rawPredicateJson;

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
    public ProvenanceVerificationStatus getVerificationStatus() { return verificationStatus; }
    public void setVerificationStatus(ProvenanceVerificationStatus verificationStatus) { this.verificationStatus = verificationStatus; }
    public String getPredicateType() { return predicateType; }
    public void setPredicateType(String predicateType) { this.predicateType = predicateType; }
    public String getSubjectDigest() { return subjectDigest; }
    public void setSubjectDigest(String subjectDigest) { this.subjectDigest = subjectDigest; }
    public boolean isSubjectMatchesArtifact() { return subjectMatchesArtifact; }
    public void setSubjectMatchesArtifact(boolean subjectMatchesArtifact) { this.subjectMatchesArtifact = subjectMatchesArtifact; }
    public String getBuilderId() { return builderId; }
    public void setBuilderId(String builderId) { this.builderId = builderId; }
    public String getSourceRepository() { return sourceRepository; }
    public void setSourceRepository(String sourceRepository) { this.sourceRepository = sourceRepository; }
    public String getSourceCommitSha() { return sourceCommitSha; }
    public void setSourceCommitSha(String sourceCommitSha) { this.sourceCommitSha = sourceCommitSha; }
    public boolean isSourceCommitMatches() { return sourceCommitMatches; }
    public void setSourceCommitMatches(boolean sourceCommitMatches) { this.sourceCommitMatches = sourceCommitMatches; }
    public String getSourceStageDecision() { return sourceStageDecision; }
    public void setSourceStageDecision(String sourceStageDecision) { this.sourceStageDecision = sourceStageDecision; }
    public String getVerifierVersion() { return verifierVersion; }
    public void setVerifierVersion(String verifierVersion) { this.verifierVersion = verifierVersion; }
    public String getDiagnosticMessage() { return diagnosticMessage; }
    public void setDiagnosticMessage(String diagnosticMessage) { this.diagnosticMessage = diagnosticMessage; }
    public String getRawPredicateJson() { return rawPredicateJson; }
    public void setRawPredicateJson(String rawPredicateJson) { this.rawPredicateJson = rawPredicateJson; }
    public Instant getVerifiedAt() { return verifiedAt; }
    public void setVerifiedAt(Instant verifiedAt) { this.verifiedAt = verifiedAt; }
    public Instant getCreatedAt() { return createdAt; }
}
