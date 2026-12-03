package com.deployshield.finding;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "finding_review_history")
public class FindingReviewHistoryEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false, updatable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false, updatable = false)
    private UUID projectId;

    @Column(name = "finding_id", nullable = false, updatable = false)
    private UUID findingId;

    @Column(name = "reviewer_user_id")
    private UUID reviewerUserId;

    @Column(name = "reviewer_email", nullable = false, length = 160)
    private String reviewerEmail;

    @Column(name = "from_status", nullable = false, length = 24)
    private String fromStatus;

    @Column(name = "to_status", nullable = false, length = 24)
    private String toStatus;

    @Column(name = "justification", nullable = false, columnDefinition = "TEXT")
    private String justification;

    @Column(name = "scope", length = 64)
    private String scope;

    @Column(name = "expires_at")
    private Instant expiresAt;

    @Column(name = "reviewed_at", nullable = false)
    private Instant reviewedAt;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected FindingReviewHistoryEntity() {
    }

    public FindingReviewHistoryEntity(
            UUID organizationId,
            UUID projectId,
            UUID findingId,
            UUID reviewerUserId,
            String reviewerEmail,
            String fromStatus,
            String toStatus,
            String justification,
            String scope,
            Instant expiresAt,
            Instant reviewedAt
    ) {
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.findingId = findingId;
        this.reviewerUserId = reviewerUserId;
        this.reviewerEmail = reviewerEmail;
        this.fromStatus = fromStatus;
        this.toStatus = toStatus;
        this.justification = justification;
        this.scope = scope;
        this.expiresAt = expiresAt;
        this.reviewedAt = reviewedAt;
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
        if (createdAt == null) createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getFindingId() { return findingId; }
    public UUID getReviewerUserId() { return reviewerUserId; }
    public String getReviewerEmail() { return reviewerEmail; }
    public String getFromStatus() { return fromStatus; }
    public String getToStatus() { return toStatus; }
    public String getJustification() { return justification; }
    public String getScope() { return scope; }
    public Instant getExpiresAt() { return expiresAt; }
    public Instant getReviewedAt() { return reviewedAt; }
}
