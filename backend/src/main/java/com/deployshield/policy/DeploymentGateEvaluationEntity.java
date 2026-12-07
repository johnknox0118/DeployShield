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
@Table(name = "deployment_gate_evaluations")
public class DeploymentGateEvaluationEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "candidate_id", nullable = false)
    private UUID candidateId;

    @Column(name = "evaluation_run_id", nullable = false)
    private UUID evaluationRunId;

    @Column(name = "engine_version", nullable = false, length = 32)
    private String engineVersion;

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

    @Column(name = "applied_exceptions_json", columnDefinition = "TEXT")
    private String appliedExceptionsJson;

    @Column(name = "recommended_actions_json", columnDefinition = "TEXT")
    private String recommendedActionsJson;

    @Column(name = "explanation", nullable = false, columnDefinition = "TEXT")
    private String explanation;

    @Column(name = "evaluated_at", nullable = false)
    private Instant evaluatedAt;

    protected DeploymentGateEvaluationEntity() {}

    public DeploymentGateEvaluationEntity(
            UUID organizationId, UUID projectId, UUID candidateId, UUID evaluationRunId, String engineVersion,
            GateDecisionType decision, boolean eligible, int blockingViolationCount, int reviewRequirementCount,
            int advisoryCount, int unknownEvidenceCount, String appliedExceptionsJson,
            String recommendedActionsJson, String explanation, Instant evaluatedAt
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.candidateId = candidateId;
        this.evaluationRunId = evaluationRunId;
        this.engineVersion = engineVersion;
        this.decision = decision;
        this.eligible = eligible;
        this.blockingViolationCount = blockingViolationCount;
        this.reviewRequirementCount = reviewRequirementCount;
        this.advisoryCount = advisoryCount;
        this.unknownEvidenceCount = unknownEvidenceCount;
        this.appliedExceptionsJson = appliedExceptionsJson;
        this.recommendedActionsJson = recommendedActionsJson;
        this.explanation = explanation;
        this.evaluatedAt = evaluatedAt != null ? evaluatedAt : Instant.now();
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (evaluatedAt == null) evaluatedAt = Instant.now(); }

    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getCandidateId() { return candidateId; }
    public UUID getEvaluationRunId() { return evaluationRunId; }
    public String getEngineVersion() { return engineVersion; }
    public GateDecisionType getDecision() { return decision; }
    public boolean isEligible() { return eligible; }
    public int getBlockingViolationCount() { return blockingViolationCount; }
    public int getReviewRequirementCount() { return reviewRequirementCount; }
    public int getAdvisoryCount() { return advisoryCount; }
    public int getUnknownEvidenceCount() { return unknownEvidenceCount; }
    public String getAppliedExceptionsJson() { return appliedExceptionsJson; }
    public String getRecommendedActionsJson() { return recommendedActionsJson; }
    public String getExplanation() { return explanation; }
    public Instant getEvaluatedAt() { return evaluatedAt; }
}
