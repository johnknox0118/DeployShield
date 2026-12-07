package com.deployshield.policy;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "policy_exception_history")
public class PolicyExceptionHistoryEntity {

    @Id
    private UUID id;

    @Column(name = "exception_id", nullable = false)
    private UUID exceptionId;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "from_status", length = 24)
    private String fromStatus;

    @Column(name = "to_status", nullable = false, length = 24)
    private String toStatus;

    @Column(name = "actor_email", nullable = false, length = 254)
    private String actorEmail;

    @Column(name = "note", columnDefinition = "TEXT")
    private String note;

    @Column(name = "changed_at", nullable = false)
    private Instant changedAt;

    protected PolicyExceptionHistoryEntity() {}

    public PolicyExceptionHistoryEntity(
            UUID exceptionId, UUID organizationId, String fromStatus, String toStatus,
            String actorEmail, String note, Instant changedAt
    ) {
        this.id = UUID.randomUUID();
        this.exceptionId = exceptionId;
        this.organizationId = organizationId;
        this.fromStatus = fromStatus;
        this.toStatus = toStatus;
        this.actorEmail = actorEmail;
        this.note = note;
        this.changedAt = changedAt != null ? changedAt : Instant.now();
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (changedAt == null) changedAt = Instant.now(); }

    public UUID getId() { return id; }
    public UUID getExceptionId() { return exceptionId; }
    public UUID getOrganizationId() { return organizationId; }
    public String getFromStatus() { return fromStatus; }
    public String getToStatus() { return toStatus; }
    public String getActorEmail() { return actorEmail; }
    public String getNote() { return note; }
    public Instant getChangedAt() { return changedAt; }
}
