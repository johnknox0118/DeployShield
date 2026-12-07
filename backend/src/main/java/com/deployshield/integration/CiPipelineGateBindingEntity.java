package com.deployshield.integration;

import com.deployshield.integration.provider.AuthorizationScope;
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
@Table(name = "ci_pipeline_gate_bindings")
public class CiPipelineGateBindingEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "pipeline_execution_id", nullable = false, unique = true)
    private UUID pipelineExecutionId;

    @Column(name = "candidate_id")
    private UUID candidateId;

    @Column(name = "evaluation_run_id")
    private UUID evaluationRunId;

    @Column(name = "decision_id")
    private UUID decisionId;

    @Column(name = "source_checksum", length = 64)
    private String sourceChecksum;

    @Column(name = "environment", nullable = false, length = 24)
    private String environment;

    @Enumerated(EnumType.STRING)
    @Column(name = "gate_decision", length = 24)
    private GateDecisionType gateDecision;

    @Column(name = "eligible", nullable = false)
    private boolean eligible;

    @Column(name = "continuation_allowed", nullable = false)
    private boolean continuationAllowed;

    @Enumerated(EnumType.STRING)
    @Column(name = "authorization_scope", nullable = false, length = 32)
    private AuthorizationScope authorizationScope = AuthorizationScope.SOURCE_STAGE_ONLY;

    @Column(name = "validity_state", length = 24)
    private String validityState;

    @Column(name = "denial_reason", length = 400)
    private String denialReason;

    @Column(name = "evaluated_at", nullable = false)
    private Instant evaluatedAt;

    @Column(name = "valid_until")
    private Instant validUntil;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected CiPipelineGateBindingEntity() {}

    public CiPipelineGateBindingEntity(
            UUID organizationId, UUID pipelineExecutionId, UUID candidateId, UUID evaluationRunId,
            UUID decisionId, String sourceChecksum, String environment, GateDecisionType gateDecision,
            boolean eligible, boolean continuationAllowed, String validityState, String denialReason,
            Instant evaluatedAt, Instant validUntil
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.pipelineExecutionId = pipelineExecutionId;
        this.candidateId = candidateId;
        this.evaluationRunId = evaluationRunId;
        this.decisionId = decisionId;
        this.sourceChecksum = sourceChecksum;
        this.environment = environment;
        this.gateDecision = gateDecision;
        this.eligible = eligible;
        this.continuationAllowed = continuationAllowed;
        this.authorizationScope = AuthorizationScope.SOURCE_STAGE_ONLY;
        this.validityState = validityState;
        this.denialReason = denialReason;
        this.evaluatedAt = evaluatedAt != null ? evaluatedAt : Instant.now();
        this.validUntil = validUntil;
        this.updatedAt = this.evaluatedAt;
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
        if (updatedAt == null) updatedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getPipelineExecutionId() { return pipelineExecutionId; }
    public UUID getCandidateId() { return candidateId; }
    public void setCandidateId(UUID candidateId) { this.candidateId = candidateId; }
    public UUID getEvaluationRunId() { return evaluationRunId; }
    public void setEvaluationRunId(UUID evaluationRunId) { this.evaluationRunId = evaluationRunId; }
    public UUID getDecisionId() { return decisionId; }
    public void setDecisionId(UUID decisionId) { this.decisionId = decisionId; }
    public String getSourceChecksum() { return sourceChecksum; }
    public void setSourceChecksum(String sourceChecksum) { this.sourceChecksum = sourceChecksum; }
    public String getEnvironment() { return environment; }
    public GateDecisionType getGateDecision() { return gateDecision; }
    public void setGateDecision(GateDecisionType gateDecision) { this.gateDecision = gateDecision; }
    public boolean isEligible() { return eligible; }
    public void setEligible(boolean eligible) { this.eligible = eligible; }
    public boolean isContinuationAllowed() { return continuationAllowed; }
    public void setContinuationAllowed(boolean continuationAllowed) { this.continuationAllowed = continuationAllowed; }
    public AuthorizationScope getAuthorizationScope() { return authorizationScope; }
    public String getValidityState() { return validityState; }
    public void setValidityState(String validityState) { this.validityState = validityState; }
    public String getDenialReason() { return denialReason; }
    public void setDenialReason(String denialReason) { this.denialReason = denialReason; }
    public Instant getEvaluatedAt() { return evaluatedAt; }
    public void setEvaluatedAt(Instant evaluatedAt) { this.evaluatedAt = evaluatedAt; }
    public Instant getValidUntil() { return validUntil; }
    public void setValidUntil(Instant validUntil) { this.validUntil = validUntil; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
