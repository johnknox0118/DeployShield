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
@Table(name = "policy_exceptions")
public class PolicyExceptionEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "policy_id")
    private UUID policyId;

    @Column(name = "rule_code", nullable = false, length = 80)
    private String ruleCode;

    @Column(name = "candidate_id")
    private UUID candidateId;

    @Column(name = "finding_id")
    private UUID findingId;

    @Column(name = "scope_label", nullable = false, length = 160)
    private String scopeLabel;

    @Column(name = "justification", nullable = false, columnDefinition = "TEXT")
    private String justification;

    @Column(name = "compensating_controls", columnDefinition = "TEXT")
    private String compensatingControls;

    @Column(name = "supporting_evidence", columnDefinition = "TEXT")
    private String supportingEvidence;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 24)
    private PolicyExceptionStatus status;

    @Column(name = "requested_by_user_id", nullable = false)
    private UUID requestedByUserId;

    @Column(name = "requested_by_email", nullable = false, length = 254)
    private String requestedByEmail;

    @Column(name = "approved_by_user_id")
    private UUID approvedByUserId;

    @Column(name = "approved_by_email", length = 254)
    private String approvedByEmail;

    @Column(name = "decision_comment", columnDefinition = "TEXT")
    private String decisionComment;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected PolicyExceptionEntity() {}

    public PolicyExceptionEntity(
            UUID organizationId, UUID projectId, UUID policyId, String ruleCode, UUID candidateId,
            UUID findingId, String scopeLabel, String justification, String compensatingControls,
            String supportingEvidence, UUID requestedByUserId, String requestedByEmail,
            Instant expiresAt, Instant now
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.policyId = policyId;
        this.ruleCode = ruleCode;
        this.candidateId = candidateId;
        this.findingId = findingId;
        this.scopeLabel = scopeLabel;
        this.justification = justification;
        this.compensatingControls = compensatingControls;
        this.supportingEvidence = supportingEvidence;
        this.status = PolicyExceptionStatus.REQUESTED;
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
    public UUID getPolicyId() { return policyId; }
    public String getRuleCode() { return ruleCode; }
    public UUID getCandidateId() { return candidateId; }
    public UUID getFindingId() { return findingId; }
    public String getScopeLabel() { return scopeLabel; }
    public String getJustification() { return justification; }
    public String getCompensatingControls() { return compensatingControls; }
    public String getSupportingEvidence() { return supportingEvidence; }
    public PolicyExceptionStatus getStatus() { return status; }
    public void setStatus(PolicyExceptionStatus status) { this.status = status; }
    public UUID getRequestedByUserId() { return requestedByUserId; }
    public String getRequestedByEmail() { return requestedByEmail; }
    public UUID getApprovedByUserId() { return approvedByUserId; }
    public void setApprovedByUserId(UUID approvedByUserId) { this.approvedByUserId = approvedByUserId; }
    public String getApprovedByEmail() { return approvedByEmail; }
    public void setApprovedByEmail(String approvedByEmail) { this.approvedByEmail = approvedByEmail; }
    public String getDecisionComment() { return decisionComment; }
    public void setDecisionComment(String decisionComment) { this.decisionComment = decisionComment; }
    public Instant getExpiresAt() { return expiresAt; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
