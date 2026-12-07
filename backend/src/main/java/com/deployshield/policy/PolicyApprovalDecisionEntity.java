package com.deployshield.policy;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "policy_approval_decisions")
public class PolicyApprovalDecisionEntity {

    @Id
    private UUID id;

    @Column(name = "approval_request_id", nullable = false)
    private UUID approvalRequestId;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "decision", nullable = false, length = 24)
    private String decision;

    @Column(name = "reviewer_user_id", nullable = false)
    private UUID reviewerUserId;

    @Column(name = "reviewer_email", nullable = false, length = 254)
    private String reviewerEmail;

    @Column(name = "comment", columnDefinition = "TEXT")
    private String comment;

    @Column(name = "decided_at", nullable = false)
    private Instant decidedAt;

    protected PolicyApprovalDecisionEntity() {}

    public PolicyApprovalDecisionEntity(
            UUID approvalRequestId, UUID organizationId, String decision,
            UUID reviewerUserId, String reviewerEmail, String comment, Instant decidedAt
    ) {
        this.id = UUID.randomUUID();
        this.approvalRequestId = approvalRequestId;
        this.organizationId = organizationId;
        this.decision = decision;
        this.reviewerUserId = reviewerUserId;
        this.reviewerEmail = reviewerEmail;
        this.comment = comment;
        this.decidedAt = decidedAt != null ? decidedAt : Instant.now();
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (decidedAt == null) decidedAt = Instant.now(); }

    public UUID getId() { return id; }
    public UUID getApprovalRequestId() { return approvalRequestId; }
    public UUID getOrganizationId() { return organizationId; }
    public String getDecision() { return decision; }
    public UUID getReviewerUserId() { return reviewerUserId; }
    public String getReviewerEmail() { return reviewerEmail; }
    public String getComment() { return comment; }
    public Instant getDecidedAt() { return decidedAt; }
}
