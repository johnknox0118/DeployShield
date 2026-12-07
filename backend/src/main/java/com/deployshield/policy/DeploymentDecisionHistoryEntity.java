package com.deployshield.policy;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "deployment_decision_history")
public class DeploymentDecisionHistoryEntity {

    @Id
    private UUID id;

    @Column(name = "decision_id", nullable = false)
    private UUID decisionId;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "from_validity", length = 24)
    private String fromValidity;

    @Column(name = "to_validity", nullable = false, length = 24)
    private String toValidity;

    @Column(name = "actor_email", nullable = false, length = 254)
    private String actorEmail;

    @Column(name = "reason", nullable = false, columnDefinition = "TEXT")
    private String reason;

    @Column(name = "changed_at", nullable = false)
    private Instant changedAt;

    protected DeploymentDecisionHistoryEntity() {}

    public DeploymentDecisionHistoryEntity(
            UUID decisionId, UUID organizationId, String fromValidity, String toValidity,
            String actorEmail, String reason, Instant changedAt
    ) {
        this.id = UUID.randomUUID();
        this.decisionId = decisionId;
        this.organizationId = organizationId;
        this.fromValidity = fromValidity;
        this.toValidity = toValidity;
        this.actorEmail = actorEmail;
        this.reason = reason;
        this.changedAt = changedAt != null ? changedAt : Instant.now();
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (changedAt == null) changedAt = Instant.now(); }

    public UUID getId() { return id; }
    public UUID getDecisionId() { return decisionId; }
    public UUID getOrganizationId() { return organizationId; }
    public String getFromValidity() { return fromValidity; }
    public String getToValidity() { return toValidity; }
    public String getActorEmail() { return actorEmail; }
    public String getReason() { return reason; }
    public Instant getChangedAt() { return changedAt; }
}
