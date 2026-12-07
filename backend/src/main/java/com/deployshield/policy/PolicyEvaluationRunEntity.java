package com.deployshield.policy;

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
@Table(name = "policy_evaluation_runs")
public class PolicyEvaluationRunEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "candidate_id")
    private UUID candidateId;

    @Column(name = "scan_id")
    private UUID scanId;

    @Column(name = "environment", nullable = false, length = 24)
    private String environment;

    @Column(name = "engine_version", nullable = false, length = 32)
    private String engineVersion;

    @Enumerated(EnumType.STRING)
    @Column(name = "evidence_status", nullable = false, length = 24)
    private EvidenceFreshnessState evidenceStatus;

    @Column(name = "policy_versions_json", nullable = false, columnDefinition = "TEXT")
    private String policyVersionsJson;

    @Column(name = "evidence_snapshot_json", nullable = false, columnDefinition = "TEXT")
    private String evidenceSnapshotJson;

    @Column(name = "total_rules", nullable = false)
    private int totalRules;

    @Column(name = "satisfied_count", nullable = false)
    private int satisfiedCount;

    @Column(name = "violated_count", nullable = false)
    private int violatedCount;

    @Column(name = "unknown_count", nullable = false)
    private int unknownCount;

    @Column(name = "not_applicable_count", nullable = false)
    private int notApplicableCount;

    @Column(name = "error_count", nullable = false)
    private int errorCount;

    @Column(name = "advisory_count", nullable = false)
    private int advisoryCount;

    @Column(name = "truncated_evaluation", nullable = false)
    private boolean truncatedEvaluation;

    @Column(name = "evaluation_ms", nullable = false)
    private long evaluationMs;

    @Column(name = "evaluated_by_email", length = 254)
    private String evaluatedByEmail;

    @Column(name = "evaluated_at", nullable = false)
    private Instant evaluatedAt;

    protected PolicyEvaluationRunEntity() {}

    public PolicyEvaluationRunEntity(
            UUID organizationId, UUID projectId, UUID candidateId, UUID scanId, String environment,
            String engineVersion, EvidenceFreshnessState evidenceStatus, String policyVersionsJson,
            String evidenceSnapshotJson, int totalRules, int satisfiedCount, int violatedCount,
            int unknownCount, int notApplicableCount, int errorCount, int advisoryCount,
            boolean truncatedEvaluation, long evaluationMs, String evaluatedByEmail, Instant evaluatedAt
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.candidateId = candidateId;
        this.scanId = scanId;
        this.environment = environment;
        this.engineVersion = engineVersion;
        this.evidenceStatus = evidenceStatus;
        this.policyVersionsJson = policyVersionsJson;
        this.evidenceSnapshotJson = evidenceSnapshotJson;
        this.totalRules = totalRules;
        this.satisfiedCount = satisfiedCount;
        this.violatedCount = violatedCount;
        this.unknownCount = unknownCount;
        this.notApplicableCount = notApplicableCount;
        this.errorCount = errorCount;
        this.advisoryCount = advisoryCount;
        this.truncatedEvaluation = truncatedEvaluation;
        this.evaluationMs = evaluationMs;
        this.evaluatedByEmail = evaluatedByEmail;
        this.evaluatedAt = evaluatedAt != null ? evaluatedAt : Instant.now();
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (evaluatedAt == null) evaluatedAt = Instant.now(); }

    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getCandidateId() { return candidateId; }
    public UUID getScanId() { return scanId; }
    public String getEnvironment() { return environment; }
    public String getEngineVersion() { return engineVersion; }
    public EvidenceFreshnessState getEvidenceStatus() { return evidenceStatus; }
    public String getPolicyVersionsJson() { return policyVersionsJson; }
    public String getEvidenceSnapshotJson() { return evidenceSnapshotJson; }
    public int getTotalRules() { return totalRules; }
    public int getSatisfiedCount() { return satisfiedCount; }
    public int getViolatedCount() { return violatedCount; }
    public int getUnknownCount() { return unknownCount; }
    public int getNotApplicableCount() { return notApplicableCount; }
    public int getErrorCount() { return errorCount; }
    public int getAdvisoryCount() { return advisoryCount; }
    public boolean isTruncatedEvaluation() { return truncatedEvaluation; }
    public long getEvaluationMs() { return evaluationMs; }
    public String getEvaluatedByEmail() { return evaluatedByEmail; }
    public Instant getEvaluatedAt() { return evaluatedAt; }
}
