package com.deployshield.artifact.model;

import com.deployshield.policy.GateDecisionType;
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
@Table(name = "artifact_policy_evaluations")
public class ArtifactPolicyEvaluationEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "artifact_id", nullable = false)
    private UUID artifactId;

    @Column(name = "artifact_scan_id")
    private UUID artifactScanId;

    @Column(name = "environment", nullable = false, length = 24)
    private String environment;

    @Column(name = "cluster_id")
    private UUID clusterId;

    @Column(name = "namespace_name", length = 128)
    private String namespaceName;

    @Column(name = "engine_version", nullable = false, length = 32)
    private String engineVersion = "pe-art-v2.0";

    @Enumerated(EnumType.STRING)
    @Column(name = "decision", nullable = false, length = 24)
    private GateDecisionType decision;

    @Column(name = "eligible", nullable = false)
    private boolean eligible;

    @Column(name = "blocking_violation_count", nullable = false)
    private int blockingViolationCount;

    @Column(name = "review_requirement_count", nullable = false)
    private int reviewRequirementCount;

    @Column(name = "advisory_count", nullable = false)
    private int advisoryCount;

    @Column(name = "unknown_evidence_count", nullable = false)
    private int unknownEvidenceCount;

    @Column(name = "policy_versions_json", nullable = false, columnDefinition = "TEXT")
    private String policyVersionsJson;

    @Column(name = "rule_results_json", nullable = false, columnDefinition = "TEXT")
    private String ruleResultsJson;

    @Column(name = "explanation", nullable = false, columnDefinition = "TEXT")
    private String explanation;

    @Column(name = "evaluated_by_email", nullable = false, length = 254)
    private String evaluatedByEmail;

    @Column(name = "evaluated_at", nullable = false)
    private Instant evaluatedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (id == null) id = UUID.randomUUID();
        if (evaluatedAt == null) evaluatedAt = now;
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
    public UUID getArtifactScanId() { return artifactScanId; }
    public void setArtifactScanId(UUID artifactScanId) { this.artifactScanId = artifactScanId; }
    public String getEnvironment() { return environment; }
    public void setEnvironment(String environment) { this.environment = environment; }
    public UUID getClusterId() { return clusterId; }
    public void setClusterId(UUID clusterId) { this.clusterId = clusterId; }
    public String getNamespaceName() { return namespaceName; }
    public void setNamespaceName(String namespaceName) { this.namespaceName = namespaceName; }
    public String getEngineVersion() { return engineVersion; }
    public void setEngineVersion(String engineVersion) { this.engineVersion = engineVersion; }
    public GateDecisionType getDecision() { return decision; }
    public void setDecision(GateDecisionType decision) { this.decision = decision; }
    public boolean isEligible() { return eligible; }
    public void setEligible(boolean eligible) { this.eligible = eligible; }
    public int getBlockingViolationCount() { return blockingViolationCount; }
    public void setBlockingViolationCount(int blockingViolationCount) { this.blockingViolationCount = blockingViolationCount; }
    public int getReviewRequirementCount() { return reviewRequirementCount; }
    public void setReviewRequirementCount(int reviewRequirementCount) { this.reviewRequirementCount = reviewRequirementCount; }
    public int getAdvisoryCount() { return advisoryCount; }
    public void setAdvisoryCount(int advisoryCount) { this.advisoryCount = advisoryCount; }
    public int getUnknownEvidenceCount() { return unknownEvidenceCount; }
    public void setUnknownEvidenceCount(int unknownEvidenceCount) { this.unknownEvidenceCount = unknownEvidenceCount; }
    public String getPolicyVersionsJson() { return policyVersionsJson; }
    public void setPolicyVersionsJson(String policyVersionsJson) { this.policyVersionsJson = policyVersionsJson; }
    public String getRuleResultsJson() { return ruleResultsJson; }
    public void setRuleResultsJson(String ruleResultsJson) { this.ruleResultsJson = ruleResultsJson; }
    public String getExplanation() { return explanation; }
    public void setExplanation(String explanation) { this.explanation = explanation; }
    public String getEvaluatedByEmail() { return evaluatedByEmail; }
    public void setEvaluatedByEmail(String evaluatedByEmail) { this.evaluatedByEmail = evaluatedByEmail; }
    public Instant getEvaluatedAt() { return evaluatedAt; }
    public void setEvaluatedAt(Instant evaluatedAt) { this.evaluatedAt = evaluatedAt; }
    public Instant getCreatedAt() { return createdAt; }
}
