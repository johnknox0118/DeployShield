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
@Table(name = "policy_approval_requests")
public class PolicyApprovalRequestEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "candidate_id", nullable = false)
    private UUID candidateId;

    @Column(name = "evaluation_run_id")
    private UUID evaluationRunId;

    @Column(name = "policy_versions_snapshot", nullable = false, columnDefinition = "TEXT")
    private String policyVersionsSnapshot;

    @Column(name = "reason", nullable = false, columnDefinition = "TEXT")
    private String reason;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 24)
    private ApprovalRequestStatus status;

    @Column(name = "requested_by_user_id", nullable = false)
    private UUID requestedByUserId;

    @Column(name = "requested_by_email", nullable = false, length = 254)
    private String requestedByEmail;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected PolicyApprovalRequestEntity() {}

    public PolicyApprovalRequestEntity(
            UUID organizationId, UUID projectId, UUID candidateId, UUID evaluationRunId,
            String policyVersionsSnapshot, String reason, UUID requestedByUserId,
            String requestedByEmail, Instant expiresAt, Instant now
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.candidateId = candidateId;
        this.evaluationRunId = evaluationRunId;
        this.policyVersionsSnapshot = policyVersionsSnapshot;
        this.reason = reason;
        this.status = ApprovalRequestStatus.PENDING;
        this.requestedByUserId = requestedByUserId;
        this.requestedByEmail = requestedByEmail;
        this.expiresAt = expiresAt;
        this.createdAt = now != null ? now : Instant.now();
        this.updatedAt = this.createdAt;
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (createdAt == null) createdAt = Instant.now(); if (updatedAt == null) updatedAt = createdAt; }

    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getCandidateId() { return candidateId; }
    public UUID getEvaluationRunId() { return evaluationRunId; }
    public String getPolicyVersionsSnapshot() { return policyVersionsSnapshot; }
    public String getReason() { return reason; }
    public ApprovalRequestStatus getStatus() { return status; }
    public void setStatus(ApprovalRequestStatus status) { this.status = status; }
    public UUID getRequestedByUserId() { return requestedByUserId; }
    public String getRequestedByEmail() { return requestedByEmail; }
    public Instant getExpiresAt() { return expiresAt; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
