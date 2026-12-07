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
@Table(name = "deployment_gate_decisions")
public class DeploymentGateDecisionEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "candidate_id", nullable = false)
    private UUID candidateId;

    @Column(name = "gate_evaluation_id", nullable = false)
    private UUID gateEvaluationId;

    @Enumerated(EnumType.STRING)
    @Column(name = "decision", nullable = false, length = 24)
    private GateDecisionType decision;

    @Column(name = "eligible", nullable = false)
    private boolean eligible;

    @Enumerated(EnumType.STRING)
    @Column(name = "validity_status", nullable = false, length = 24)
    private DecisionValidityStatus validityStatus;

    @Column(name = "invalidation_reason", columnDefinition = "TEXT")
    private String invalidationReason;

    @Column(name = "policy_versions_json", nullable = false, columnDefinition = "TEXT")
    private String policyVersionsJson;

    @Column(name = "valid_until", nullable = false)
    private Instant validUntil;

    @Column(name = "decided_at", nullable = false)
    private Instant decidedAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected DeploymentGateDecisionEntity() {}

    public DeploymentGateDecisionEntity(
            UUID organizationId, UUID projectId, UUID candidateId, UUID gateEvaluationId,
            GateDecisionType decision, boolean eligible, DecisionValidityStatus validityStatus,
            String invalidationReason, String policyVersionsJson, Instant validUntil, Instant now
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.candidateId = candidateId;
        this.gateEvaluationId = gateEvaluationId;
        this.decision = decision;
        this.eligible = eligible;
        this.validityStatus = validityStatus != null ? validityStatus : DecisionValidityStatus.VALID;
        this.invalidationReason = invalidationReason;
        this.policyVersionsJson = policyVersionsJson;
        this.validUntil = validUntil;
        this.decidedAt = now != null ? now : Instant.now();
        this.updatedAt = this.decidedAt;
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (decidedAt == null) decidedAt = Instant.now(); if (updatedAt == null) updatedAt = decidedAt; }

    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getCandidateId() { return candidateId; }
    public UUID getGateEvaluationId() { return gateEvaluationId; }
    public GateDecisionType getDecision() { return decision; }
    public boolean isEligible() { return eligible; }
    public void setEligible(boolean eligible) { this.eligible = eligible; }
    public DecisionValidityStatus getValidityStatus() { return validityStatus; }
    public void setValidityStatus(DecisionValidityStatus validityStatus) { this.validityStatus = validityStatus; }
    public String getInvalidationReason() { return invalidationReason; }
    public void setInvalidationReason(String invalidationReason) { this.invalidationReason = invalidationReason; }
    public String getPolicyVersionsJson() { return policyVersionsJson; }
    public Instant getValidUntil() { return validUntil; }
    public Instant getDecidedAt() { return decidedAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
